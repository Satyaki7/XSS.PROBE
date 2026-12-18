import { neutralizeFindingOnElement } from '@/lib/xss/mitigator';
import { DomMutationMonitor } from '@/lib/xss/monitor';
import { runInitialDomScan, sortFindingsBySeverity } from '@/lib/xss/scanner';
import {
  DEFAULT_MITIGATION_CONFIG,
  type ExtensionMessage,
  type Finding,
  type MitigationAction,
  type MitigationConfig,
  type ScanResult,
} from '@/lib/xss/types';

declare global {
  interface Window {
    __xssProbeInitialized?: boolean;
  }
}

export default defineContentScript({
  matches: ['http://*/*', 'https://*/*', 'file://*/*'],
  runAt: 'document_start',
  allFrames: true,
  main() {
    if (window.__xssProbeInitialized) return;
    window.__xssProbeInitialized = true;

    let isScanning = false;
    let mitigationConfig: MitigationConfig = { ...DEFAULT_MITIGATION_CONFIG };
    let currentFindings: Finding[] = [];
    const preventiveFindings: Finding[] = [];
    const preventiveIds = new Set<string>();
    let mitigationHistory: MitigationAction[] = [];
    let elementRegistry = new Map<string, WeakRef<Element>>();
    const knownFindingIds = new Set<string>();
    let monitor: DomMutationMonitor | null = null;

    window.addEventListener('__xssprobe_preventive_finding__', (event) => {
      const detail = (event as CustomEvent<Finding>).detail;
      if (!detail || !detail.id || preventiveIds.has(detail.id)) return;
      preventiveIds.add(detail.id);
      preventiveFindings.push(detail);
      knownFindingIds.add(detail.id);
      currentFindings = sortFindingsBySeverity([...currentFindings, detail]);

      const msg: ExtensionMessage = {
        type: 'PREVENTIVE_FINDINGS',
        payload: {
          pageUrl: window.location.href,
          findings: [detail],
        },
      };
      void browser.runtime.sendMessage(msg).catch(() => {
        // Popup/background may not be listening
      });
    });

    try {
      window.dispatchEvent(new CustomEvent('__xssprobe_request_replay__'));
    } catch {
      // Ignore
    }

    // Only the top frame coordinates full DOM scans; subframes only bridge preventive findings
    if (window !== window.top) return;

    const ensureMonitorStarted = () => {
      if (monitor?.isActive()) return;
      const root = document.documentElement ?? document.body;
      if (!root) return;

      monitor = new DomMutationMonitor({
        pageUrl: window.location.href,
        getMitigationConfig: () => mitigationConfig,
        knownFindingIds,
        elementRegistry,
        onNewFindings: (newFindings, newActions) => {
          currentFindings = sortFindingsBySeverity([
            ...currentFindings,
            ...newFindings,
          ]);
          mitigationHistory = [...mitigationHistory, ...newActions];

          const msg: ExtensionMessage = {
            type: 'MUTATION_FINDINGS',
            payload: {
              pageUrl: window.location.href,
              findings: newFindings,
              mitigationHistory: newActions,
            },
          };
          void browser.runtime.sendMessage(msg).catch(() => {
            // Popup/background may not be listening
          });
        },
      });
      monitor.start(root);
    };

    browser.runtime.onMessage.addListener(
      (message: ExtensionMessage, _sender, sendResponse) => {
        if (message.type === 'PING_CONTENT_SCRIPT') {
          sendResponse({ ok: true });
          return false;
        }

        if (message.type === 'UPDATE_MITIGATION_CONFIG') {
          mitigationConfig = message.config;
          sendResponse({ ok: true });
          return false;
        }

        if (message.type === 'MITIGATE_FINDING') {
          const finding = currentFindings.find(
            (f) => f.id === message.findingId,
          );
          const element = elementRegistry.get(message.findingId)?.deref();
          if (!finding || !element || !element.isConnected) {
            sendResponse({
              ok: false,
              error:
                'Target element is no longer present in the DOM and cannot be mitigated.',
            });
            return false;
          }

          const { updatedFinding, action } = neutralizeFindingOnElement(
            element,
            finding,
            mitigationConfig,
            true,
          );
          currentFindings = currentFindings.map((f) =>
            f.id === updatedFinding.id ? updatedFinding : f,
          );
          if (action) {
            mitigationHistory = [...mitigationHistory, action];
          }
          sendResponse({ ok: true, updatedFinding, action });
          return false;
        }

        if (message.type === 'SCAN_TAB_REQUEST') {
          if (isScanning) {
            sendResponse({
              ok: false,
              error: 'A scan is already in progress on this tab.',
            });
            return false;
          }

          if (message.mitigationConfig) {
            mitigationConfig = message.mitigationConfig;
          }

          const root = document.documentElement ?? document.body;
          if (!root) {
            sendResponse({
              ok: false,
              error: 'Document root is not available for scanning.',
            });
            return false;
          }

          isScanning = true;

          void (async () => {
            try {
              const output = await runInitialDomScan(
                root,
                window.location.href,
                mitigationConfig,
                (progress) => {
                  const progressMsg: ExtensionMessage = {
                    type: 'SCAN_PROGRESS',
                    payload: { ...progress, tabId: message.tabId },
                  };
                  void browser.runtime.sendMessage(progressMsg).catch(() => {
                    // Ignore when popup is closed
                  });
                },
              );

              currentFindings = sortFindingsBySeverity([
                ...preventiveFindings,
                ...output.findings,
              ]);
              mitigationHistory = output.mitigationHistory;
              elementRegistry = output.elementRegistry;
              knownFindingIds.clear();
              for (const f of currentFindings) {
                knownFindingIds.add(f.id);
              }

              ensureMonitorStarted();
              monitor?.updatePageUrl(window.location.href);

              const result: ScanResult = {
                tabId: message.tabId ?? -1,
                pageUrl: window.location.href,
                hostname: window.location.hostname || window.location.protocol,
                findings: currentFindings,
                mitigationHistory,
                scannedElements: output.scannedElements,
                scannedAt: Date.now(),
                monitoringActive: monitor?.isActive() ?? false,
              };

              const completeMsg: ExtensionMessage = {
                type: 'SCAN_COMPLETE',
                payload: result,
              };
              void browser.runtime.sendMessage(completeMsg).catch(() => {
                // Ignore if background/popup listener unavailable
              });

              sendResponse({ ok: true, result });
            } catch (err) {
              sendResponse({
                ok: false,
                error:
                  err instanceof Error
                    ? err.message
                    : 'Unexpected error during DOM scan.',
              });
            } finally {
              isScanning = false;
            }
          })();

          return true; // Keep message channel open for async response
        }

        return false;
      },
    );
  },
});
