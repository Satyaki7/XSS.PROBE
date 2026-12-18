import { sortFindingsBySeverity } from '@/lib/xss/scanner';
import {
  DEFAULT_MITIGATION_CONFIG,
  type ExtensionMessage,
  type MitigationConfig,
  type ScanResult,
} from '@/lib/xss/types';

const CONFIG_STORAGE_KEY = 'xssprobe_mitigation_config';

function isScannableUrl(url?: string): boolean {
  if (!url) return false;
  const lower = url.toLowerCase();
  if (
    !lower.startsWith('http://') &&
    !lower.startsWith('https://') &&
    !lower.startsWith('file://')
  ) {
    return false;
  }
  if (
    lower.startsWith('https://chromewebstore.google.com') ||
    lower.startsWith('https://chrome.google.com/webstore')
  ) {
    return false;
  }
  return true;
}

export default defineBackground(() => {
  const tabResults = new Map<number, ScanResult>();
  const tabPreventiveFindings = new Map<number, ScanResult['findings']>();
  const autoRescanTabs = new Set<number>();
  const pendingAutoScans = new Set<number>();
  let mitigationConfig: MitigationConfig = { ...DEFAULT_MITIGATION_CONFIG };

  void browser.storage.local
    .get(CONFIG_STORAGE_KEY)
    .then((stored) => {
      const saved = stored[CONFIG_STORAGE_KEY] as MitigationConfig | undefined;
      if (saved && typeof saved.enabled === 'boolean') {
        mitigationConfig = { ...DEFAULT_MITIGATION_CONFIG, ...saved };
      }
    })
    .catch(() => {
      // Ignore storage read errors
    });

  const triggerAutoScan = async (tabId: number) => {
    if (pendingAutoScans.has(tabId)) return;
    pendingAutoScans.add(tabId);

    const request: ExtensionMessage = {
      type: 'SCAN_TAB_REQUEST',
      tabId,
      mitigationConfig,
    };

    try {
      let response: { ok?: boolean; result?: ScanResult } | undefined;
      try {
        response = (await browser.tabs.sendMessage(tabId, request)) as {
          ok?: boolean;
          result?: ScanResult;
        };
      } catch {
        await browser.scripting.executeScript({
          target: { tabId },
          files: ['/content-scripts/content.js'],
        });
        response = (await browser.tabs.sendMessage(tabId, request)) as {
          ok?: boolean;
          result?: ScanResult;
        };
      }

      if (response?.ok && response.result) {
        tabResults.set(tabId, { ...response.result, tabId });
      }
    } catch {
      // Tab may have navigated away or become restricted mid-scan
    } finally {
      pendingAutoScans.delete(tabId);
    }
  };

  browser.tabs.onRemoved.addListener((tabId) => {
    tabResults.delete(tabId);
    tabPreventiveFindings.delete(tabId);
    autoRescanTabs.delete(tabId);
    pendingAutoScans.delete(tabId);
  });

  browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'loading') {
      tabResults.delete(tabId);
      tabPreventiveFindings.delete(tabId);
      return;
    }

    if (changeInfo.url) {
      const existing = tabResults.get(tabId);
      if (existing && existing.pageUrl !== changeInfo.url) {
        tabResults.delete(tabId);
      }
    }

    if (!autoRescanTabs.has(tabId)) return;

    const shouldRescanOnComplete = changeInfo.status === 'complete';
    const shouldRescanOnSpaNav =
      Boolean(changeInfo.url) && tab.status === 'complete';

    if (
      (shouldRescanOnComplete || shouldRescanOnSpaNav) &&
      isScannableUrl(tab.url)
    ) {
      void triggerAutoScan(tabId);
    }
  });

  browser.runtime.onMessage.addListener(
    (message: ExtensionMessage, sender, sendResponse) => {
      if (message.type === 'SCAN_COMPLETE') {
        const tabId = sender.tab?.id ?? message.payload.tabId;
        if (typeof tabId === 'number' && tabId >= 0) {
          tabResults.set(tabId, { ...message.payload, tabId });
          autoRescanTabs.add(tabId);
        }
        sendResponse({ ok: true });
        return false;
      }

      if (message.type === 'MUTATION_FINDINGS') {
        const tabId = sender.tab?.id;
        if (typeof tabId === 'number' && tabId >= 0) {
          const existing = tabResults.get(tabId);
          if (existing) {
            const existingIds = new Set(existing.findings.map((f) => f.id));
            const uniqueNew = message.payload.findings.filter(
              (f) => !existingIds.has(f.id),
            );
            if (uniqueNew.length > 0) {
              tabResults.set(tabId, {
                ...existing,
                findings: sortFindingsBySeverity([
                  ...existing.findings,
                  ...uniqueNew,
                ]),
                mitigationHistory: [
                  ...existing.mitigationHistory,
                  ...message.payload.mitigationHistory,
                ],
                monitoringActive: true,
              });
            }
          }
        }
        sendResponse({ ok: true });
        return false;
      }

      if (message.type === 'PREVENTIVE_FINDINGS') {
        const tabId = sender.tab?.id;
        if (typeof tabId === 'number' && tabId >= 0) {
          const prevList = tabPreventiveFindings.get(tabId) ?? [];
          const prevIds = new Set(prevList.map((f) => f.id));
          const uniquePrev = message.payload.findings.filter(
            (f) => !prevIds.has(f.id),
          );
          if (uniquePrev.length > 0) {
            tabPreventiveFindings.set(tabId, [...prevList, ...uniquePrev]);
          }

          const existing = tabResults.get(tabId);
          if (existing) {
            const existingIds = new Set(existing.findings.map((f) => f.id));
            const uniqueNew = message.payload.findings.filter(
              (f) => !existingIds.has(f.id),
            );
            if (uniqueNew.length > 0) {
              tabResults.set(tabId, {
                ...existing,
                findings: sortFindingsBySeverity([
                  ...existing.findings,
                  ...uniqueNew,
                ]),
              });
            }
          }
        }
        sendResponse({ ok: true });
        return false;
      }

      if (message.type === 'GET_TAB_STATE') {
        const storedResult = tabResults.get(message.tabId) ?? null;
        const preventive = tabPreventiveFindings.get(message.tabId) ?? [];
        let result = storedResult;
        if (result && preventive.length > 0) {
          const ids = new Set(result.findings.map((f) => f.id));
          const missing = preventive.filter((f) => !ids.has(f.id));
          if (missing.length > 0) {
            result = {
              ...result,
              findings: sortFindingsBySeverity([...result.findings, ...missing]),
            };
          }
        }
        sendResponse({
          ok: true,
          result,
          preventiveFindings: preventive,
          mitigationConfig,
        });
        return false;
      }

      if (message.type === 'UPDATE_MITIGATION_CONFIG') {
        mitigationConfig = message.config;
        void browser.storage.local
          .set({ [CONFIG_STORAGE_KEY]: mitigationConfig })
          .catch(() => {});

        if (typeof message.tabId === 'number' && message.tabId >= 0) {
          void browser.tabs
            .sendMessage(message.tabId, {
              type: 'UPDATE_MITIGATION_CONFIG',
              config: mitigationConfig,
            } satisfies ExtensionMessage)
            .catch(() => {});
        }
        sendResponse({ ok: true, mitigationConfig });
        return false;
      }

      if (message.type === 'MITIGATE_FINDING') {
        void (async () => {
          try {
            const response = (await browser.tabs.sendMessage(message.tabId, {
              type: 'MITIGATE_FINDING',
              tabId: message.tabId,
              findingId: message.findingId,
            } satisfies ExtensionMessage)) as {
              ok: boolean;
              updatedFinding?: ScanResult['findings'][number];
              action?: ScanResult['mitigationHistory'][number];
              error?: string;
            };

            if (response.ok && response.updatedFinding) {
              const existing = tabResults.get(message.tabId);
              if (existing) {
                tabResults.set(message.tabId, {
                  ...existing,
                  findings: existing.findings.map((f) =>
                    f.id === response.updatedFinding?.id
                      ? response.updatedFinding
                      : f,
                  ),
                  mitigationHistory: response.action
                    ? [...existing.mitigationHistory, response.action]
                    : existing.mitigationHistory,
                });
              }
            }
            sendResponse(response);
          } catch (err) {
            sendResponse({
              ok: false,
              error:
                err instanceof Error
                  ? err.message
                  : 'Unable to communicate with active tab.',
            });
          }
        })();
        return true;
      }

      return false;
    },
  );
});
