import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Radar,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { sortFindingsBySeverity } from '@/lib/xss/scanner';
import {
  DEFAULT_MITIGATION_CONFIG,
  type ExtensionMessage,
  type Finding,
  type MitigationAction,
  type MitigationConfig,
  type MitigationStatus,
  type ScanProgressPayload,
  type ScanResult,
  type Severity,
} from '@/lib/xss/types';

type ScanPhase = 'idle' | 'scanning' | 'results' | 'error';

const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: 'bg-[#EF4444]/15 text-[#F87171] border border-[#EF4444]/40',
  HIGH: 'bg-[#F97316]/15 text-[#FB923C] border border-[#F97316]/40',
  MEDIUM: 'bg-[#FACC15]/15 text-[#FACC15] border border-[#FACC15]/40',
  LOW: 'bg-[#94A3B8]/15 text-[#CBD5E1] border border-[#94A3B8]/30',
};

const STATUS_STYLES: Record<MitigationStatus, { text: string; dot: string }> = {
  ACTIVE: { text: 'text-[#F87171]', dot: 'bg-[#EF4444]' },
  'NEEDS ATTENTION': { text: 'text-[#FACC15]', dot: 'bg-[#FACC15]' },
  NEUTRALIZED: { text: 'text-[#4ADE80]', dot: 'bg-[#22C55E]' },
  BLOCKED: { text: 'text-[#38BDF8]', dot: 'bg-[#38BDF8]' },
};

function isRestrictedUrl(url?: string): { restricted: boolean; reason?: string } {
  if (!url) {
    return { restricted: true, reason: 'Active tab URL is unavailable.' };
  }
  const lower = url.toLowerCase();
  if (
    lower.startsWith('chrome://') ||
    lower.startsWith('edge://') ||
    lower.startsWith('about:') ||
    lower.startsWith('chrome-extension://') ||
    lower.startsWith('moz-extension://') ||
    lower.startsWith('devtools://') ||
    lower.startsWith('view-source:')
  ) {
    return {
      restricted: true,
      reason: 'Browser internal pages cannot be scanned by extensions.',
    };
  }
  if (
    lower.startsWith('https://chromewebstore.google.com') ||
    lower.startsWith('https://chrome.google.com/webstore')
  ) {
    return {
      restricted: true,
      reason: 'Chrome Web Store pages restrict extension script access.',
    };
  }
  return { restricted: false };
}

function formatHostname(url?: string): string {
  if (!url) return 'unknown-target';
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'file:') return 'local-file';
    return parsed.hostname || parsed.protocol.replace(':', '');
  } catch {
    return 'unknown-target';
  }
}

function App() {
  const [phase, setPhase] = useState<ScanPhase>('idle');
  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [hostname, setHostname] = useState<string>('loading...');
  const [pageRestricted, setPageRestricted] = useState<boolean>(false);
  const [progress, setProgress] = useState<ScanProgressPayload>({
    step: 0,
    totalSteps: 5,
    percent: 0,
    label: '> Initializing DOM scanner...',
  });
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scannedElements, setScannedElements] = useState<number>(0);
  const [monitoringActive, setMonitoringActive] = useState<boolean>(false);
  const [mitigationConfig, setMitigationConfig] = useState<MitigationConfig>(
    DEFAULT_MITIGATION_CONFIG,
  );
  const [mitigationHistory, setMitigationHistory] = useState<
    MitigationAction[]
  >([]);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null,
  );
  const [errorMessage, setErrorMessage] = useState<string>('');

  const loadActiveTabState = useCallback(async () => {
    try {
      const [tab] = await browser.tabs.query({
        active: true,
        currentWindow: true,
      });
      if (!tab || typeof tab.id !== 'number') {
        setHostname('no-active-tab');
        setPageRestricted(true);
        setErrorMessage('No active browser tab found.');
        setPhase('error');
        return;
      }

      setActiveTabId(tab.id);
      setHostname(formatHostname(tab.url));

      const restriction = isRestrictedUrl(tab.url);
      if (restriction.restricted) {
        setPageRestricted(true);
        setErrorMessage(restriction.reason ?? 'This page cannot be scanned.');
        setPhase('error');
        return;
      }

      setPageRestricted(false);

      const response = (await browser.runtime.sendMessage({
        type: 'GET_TAB_STATE',
        tabId: tab.id,
      } satisfies ExtensionMessage)) as {
        ok?: boolean;
        result?: ScanResult | null;
        preventiveFindings?: Finding[];
        mitigationConfig?: MitigationConfig;
      };

      if (response?.mitigationConfig) {
        setMitigationConfig(response.mitigationConfig);
      }

      if (response?.result) {
        setFindings(response.result.findings);
        setScannedElements(response.result.scannedElements);
        setMonitoringActive(response.result.monitoringActive);
        setMitigationHistory(response.result.mitigationHistory);
        setPhase('results');
      } else if (
        response?.preventiveFindings &&
        response.preventiveFindings.length > 0
      ) {
        setFindings(sortFindingsBySeverity(response.preventiveFindings));
        setPhase('results');
      }
    } catch {
      // Leave in idle state if background hasn't initialized yet
    }
  }, []);

  useEffect(() => {
    void loadActiveTabState();
  }, [loadActiveTabState]);

  useEffect(() => {
    const listener = (
      message: ExtensionMessage,
      sender: { tab?: { id?: number } },
    ) => {
      if (message.type === 'SCAN_PROGRESS') {
        if (
          message.payload.tabId === undefined ||
          message.payload.tabId === activeTabId
        ) {
          setProgress(message.payload);
        }
      } else if (message.type === 'SCAN_COMPLETE') {
        const msgTabId = sender.tab?.id ?? message.payload.tabId;
        if (activeTabId !== null && msgTabId === activeTabId) {
          setHostname(formatHostname(message.payload.pageUrl));
          setPageRestricted(false);
          setFindings(message.payload.findings);
          setScannedElements(message.payload.scannedElements);
          setMonitoringActive(message.payload.monitoringActive);
          setMitigationHistory(message.payload.mitigationHistory);
          setPhase('results');
        }
      } else if (message.type === 'PREVENTIVE_FINDINGS') {
        const msgTabId = sender.tab?.id;
        if (activeTabId !== null && msgTabId === activeTabId) {
          setFindings((prev) => {
            const existingIds = new Set(prev.map((f) => f.id));
            const uniqueNew = message.payload.findings.filter(
              (f) => !existingIds.has(f.id),
            );
            if (uniqueNew.length === 0) return prev;
            return sortFindingsBySeverity([...prev, ...uniqueNew]);
          });
          setPhase((prevPhase) =>
            prevPhase === 'idle' ? 'results' : prevPhase,
          );
        }
      } else if (message.type === 'MUTATION_FINDINGS') {
        setFindings((prev) => {
          const existingIds = new Set(prev.map((f) => f.id));
          const uniqueNew = message.payload.findings.filter(
            (f) => !existingIds.has(f.id),
          );
          if (uniqueNew.length === 0) return prev;
          return sortFindingsBySeverity([...prev, ...uniqueNew]);
        });
        if (message.payload.mitigationHistory.length > 0) {
          setMitigationHistory((prev) => [
            ...prev,
            ...message.payload.mitigationHistory,
          ]);
        }
      }
    };

    browser.runtime.onMessage.addListener(listener);
    return () => {
      browser.runtime.onMessage.removeListener(listener);
    };
  }, [activeTabId]);

  const sendScanToTab = async (tabId: number): Promise<ScanResult> => {
    const request: ExtensionMessage = {
      type: 'SCAN_TAB_REQUEST',
      tabId,
      mitigationConfig,
    };

    const send = () =>
      browser.tabs.sendMessage(tabId, request) as Promise<{
        ok?: boolean;
        result?: ScanResult;
        error?: string;
      }>;

    let response: { ok?: boolean; result?: ScanResult; error?: string };
    try {
      response = await send();
    } catch {
      // Content script may be missing on tabs opened before install/reload; inject once
      await browser.scripting.executeScript({
        target: { tabId },
        files: ['/content-scripts/content.js'],
      });
      response = await send();
    }

    if (!response?.ok || !response.result) {
      throw new Error(
        response?.error ?? 'Content script failed to return scan results.',
      );
    }

    return response.result;
  };

  const handleScan = async () => {
    if (phase === 'scanning') return;

    setErrorMessage('');
    setSelectedFindingId(null);
    setProgress({
      step: 1,
      totalSteps: 5,
      percent: 10,
      label: '> Inspecting DOM elements and attributes...',
    });
    setPhase('scanning');

    try {
      const [tab] = await browser.tabs.query({
        active: true,
        currentWindow: true,
      });
      if (!tab || typeof tab.id !== 'number') {
        throw new Error('No active tab available to scan.');
      }

      setActiveTabId(tab.id);
      setHostname(formatHostname(tab.url));

      const restriction = isRestrictedUrl(tab.url);
      if (restriction.restricted) {
        setPageRestricted(true);
        throw new Error(restriction.reason ?? 'This page cannot be scanned.');
      }
      setPageRestricted(false);

      const result = await sendScanToTab(tab.id);
      setFindings(result.findings);
      setScannedElements(result.scannedElements);
      setMonitoringActive(result.monitoringActive);
      setMitigationHistory(result.mitigationHistory);
      setPhase('results');
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Scan failed due to a communication error.',
      );
      setPhase('error');
    }
  };

  const handleToggleAutoMitigate = async () => {
    const nextConfig: MitigationConfig = {
      ...mitigationConfig,
      enabled: !mitigationConfig.enabled,
    };
    setMitigationConfig(nextConfig);
    try {
      await browser.runtime.sendMessage({
        type: 'UPDATE_MITIGATION_CONFIG',
        tabId: activeTabId ?? undefined,
        config: nextConfig,
      } satisfies ExtensionMessage);
    } catch {
      // Non-fatal
    }
  };

  const handleNeutralizeFinding = async (findingId: string) => {
    if (activeTabId === null) return;
    try {
      const response = (await browser.runtime.sendMessage({
        type: 'MITIGATE_FINDING',
        tabId: activeTabId,
        findingId,
      } satisfies ExtensionMessage)) as {
        ok?: boolean;
        updatedFinding?: Finding;
        action?: MitigationAction;
        error?: string;
      };

      if (!response?.ok || !response.updatedFinding) {
        setErrorMessage(
          response?.error ?? 'Could not neutralize target attribute.',
        );
        return;
      }

      setFindings((prev) =>
        prev.map((f) =>
          f.id === response.updatedFinding?.id ? response.updatedFinding : f,
        ),
      );
      if (response.action) {
        setMitigationHistory((prev) => [...prev, response.action!]);
      }
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Mitigation request failed.',
      );
    }
  };

  const isScanning = phase === 'scanning';
  const selectedFinding = findings.find((f) => f.id === selectedFindingId);

  return (
    <main className="w-full min-w-[380px] bg-[#0A0A0C] text-[#F4F4F6] border border-[#262630] flex flex-col">
      {/* Header */}
      <header className="px-4 py-3 border-b border-[#262630] bg-[#121216] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 bg-[#FACC15] text-[#0A0A0C] flex items-center justify-center badge-edgy shrink-0">
            <Shield className="w-4 h-4" strokeWidth={2.25} />
          </div>
          <div className="min-w-0">
            <div className="text-[12px] font-extrabold tracking-widest uppercase text-[#F4F4F6] leading-none">
              XSS.PROBE
            </div>
            <div className="text-[10px] text-[#8A8A9E] mt-1 truncate">
              {hostname}
            </div>
          </div>
        </div>

        <span className="badge-edgy inline-flex items-center gap-1.5 px-2 py-1 text-[10px] font-semibold tracking-wider uppercase bg-[#191920] border border-[#FACC15]/30 text-[#FACC15] shrink-0">
          <span className="w-1.5 h-1.5 bg-[#FACC15] inline-block" />
          {monitoringActive ? 'MONITORING' : 'LIVE'}
        </span>
      </header>

      {/* Main Body */}
      <section className="p-4 flex flex-col gap-3">
        {/* Primary Edgy CTA */}
        <div className="p-[1px] bg-[#FACC15] edgy-frame">
          <button
            type="button"
            disabled={isScanning}
            onClick={() => void handleScan()}
            className="btn-edgy w-full bg-[#FACC15] text-[#0A0A0C] px-4 py-2.5 text-[12px] font-extrabold tracking-widest uppercase flex items-center justify-center gap-2 cursor-pointer"
          >
            {isScanning ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={2.5} />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <Radar className="w-4 h-4" strokeWidth={2.5} />
                <span>
                  {phase === 'error' ? 'Retry Scan' : 'Scan for Risks'}
                </span>
              </>
            )}
          </button>
        </div>

        {/* Conservative Mitigation Toggle */}
        {!pageRestricted && (
          <div className="flex items-center justify-between px-1 text-[10px]">
            <span className="text-[#8A8A9E] uppercase tracking-wider">
              Auto-Mitigate High-Confidence Attrs
            </span>
            <button
              type="button"
              onClick={() => void handleToggleAutoMitigate()}
              className={`badge-edgy px-2 py-0.5 font-bold uppercase tracking-wider border cursor-pointer transition-colors ${
                mitigationConfig.enabled
                  ? 'bg-[#FACC15]/15 text-[#FACC15] border-[#FACC15]/40'
                  : 'bg-[#121216] text-[#8A8A9E] border-[#262630] hover:text-[#F4F4F6]'
              }`}
            >
              {mitigationConfig.enabled ? 'ON' : 'OFF'}
            </button>
          </div>
        )}

        {/* Ready State */}
        {phase === 'idle' && (
          <div className="border border-[#262630] bg-[#121216] px-3.5 py-3 flex items-start gap-2.5">
            <Terminal
              className="w-4 h-4 text-[#FACC15] mt-0.5 shrink-0"
              strokeWidth={2}
            />
            <div className="flex flex-col gap-1">
              <span className="text-[10px] font-bold uppercase tracking-wider text-[#F4F4F6]">
                DOM &amp; Payload Analyzer
              </span>
              <p className="text-[11px] leading-relaxed text-[#8A8A9E]">
                Click <span className="text-[#FACC15]">Scan for Risks</span> to
                heuristically audit inline event handlers, dangerous URL
                schemes, SVG patterns, and embedded HTML on the current page.
              </p>
            </div>
          </div>
        )}

        {/* Loading State */}
        {phase === 'scanning' && (
          <div className="border border-[#FACC15]/45 bg-[#121216] p-3.5 flex flex-col gap-2.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-[#FACC15] font-bold tracking-wider uppercase">
                Analyzing Target
              </span>
              <span className="text-[#FACC15] font-semibold tabular-nums">
                {progress.percent}%
              </span>
            </div>
            <div className="w-full h-1.5 bg-[#191920] overflow-hidden">
              <div className="scan-bar-indicator h-full w-2/5 bg-[#FACC15]" />
            </div>
            <div className="text-[10px] text-[#8A8A9E] truncate">
              {progress.label}
            </div>
          </div>
        )}

        {/* Error State */}
        {phase === 'error' && (
          <div className="border border-[#EF4444]/40 bg-[#121216] px-3.5 py-3 flex items-start gap-2.5">
            <AlertTriangle
              className="w-4 h-4 text-[#F87171] mt-0.5 shrink-0"
              strokeWidth={2}
            />
            <div className="flex flex-col gap-1 min-w-0">
              <span className="text-[10px] font-bold uppercase tracking-wider text-[#F87171]">
                {pageRestricted ? 'Restricted Page' : 'Scan Error'}
              </span>
              <p className="text-[11px] leading-relaxed text-[#8A8A9E]">
                {errorMessage}
              </p>
            </div>
          </div>
        )}

        {/* Results State: Clean */}
        {phase === 'results' && findings.length === 0 && (
          <div className="border border-[#22C55E]/35 bg-[#121216] px-3.5 py-3 flex items-start gap-2.5">
            <CheckCircle2
              className="w-4 h-4 text-[#4ADE80] mt-0.5 shrink-0"
              strokeWidth={2}
            />
            <div className="flex flex-col gap-1">
              <span className="text-[10px] font-bold uppercase tracking-wider text-[#4ADE80]">
                No Suspicious DOM Patterns Detected
              </span>
              <p className="text-[11px] leading-relaxed text-[#8A8A9E]">
                Audited {scannedElements} DOM elements. Heuristic monitoring
                remains active for dynamic DOM mutations.
              </p>
            </div>
          </div>
        )}

        {/* Results State: Findings Table */}
        {phase === 'results' && findings.length > 0 && (
          <section className="flex flex-col gap-2">
            <div className="flex items-center justify-between text-[10px] px-0.5">
              <span className="text-[#FACC15] font-bold tracking-wider uppercase tabular-nums">
                {findings.length}{' '}
                {findings.length === 1 ? 'Pattern' : 'Patterns'} Detected
              </span>
              <span className="text-[#8A8A9E] uppercase tracking-wider tabular-nums">
                {scannedElements} Nodes • Heuristic Audit
              </span>
            </div>

            <div className="border border-[#262630] bg-[#121216] overflow-hidden max-h-[260px] overflow-y-auto">
              <table className="w-full border-collapse text-left">
                <thead className="sticky top-0 z-10">
                  <tr className="border-b border-[#262630] bg-[#191920]">
                    <th className="py-2 pl-2.5 pr-1.5 text-[10px] font-bold uppercase tracking-wider text-[#8A8A9E]">
                      Vulnerability
                    </th>
                    <th className="py-2 px-1.5 text-[10px] font-bold uppercase tracking-wider text-[#8A8A9E]">
                      Severity
                    </th>
                    <th className="py-2 pl-1.5 pr-2.5 text-[10px] font-bold uppercase tracking-wider text-[#8A8A9E] text-right">
                      Status
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#262630]/80 text-[11px]">
                  {findings.map((item) => {
                    const badgeClass = SEVERITY_STYLES[item.severity];
                    const statusStyle = STATUS_STYLES[item.status];
                    const isSelected = item.id === selectedFindingId;
                    return (
                      <tr
                        key={item.id}
                        onClick={() =>
                          setSelectedFindingId(isSelected ? null : item.id)
                        }
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-[#191920]'
                            : 'hover:bg-[#191920]/70'
                        }`}
                      >
                        <td className="py-2 pl-2.5 pr-1.5 text-[10.5px] text-[#F4F4F6] font-medium">
                          {item.threatType}
                        </td>
                        <td className="py-2 px-1.5 whitespace-nowrap">
                          <span
                            className={`badge-edgy inline-block px-1.5 py-0.5 text-[9.5px] font-bold tracking-wider ${badgeClass}`}
                          >
                            {item.severity}
                          </span>
                        </td>
                        <td className="py-2 pl-1.5 pr-2.5 text-right whitespace-nowrap">
                          <span
                            className={`inline-flex items-center justify-end gap-1.5 text-[9.5px] font-semibold tracking-wide ${statusStyle.text}`}
                          >
                            <span
                              className={`w-1.5 h-1.5 inline-block shrink-0 ${statusStyle.dot}`}
                            />
                            {item.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Selected Finding Detail & Conservative Mitigation */}
            {selectedFinding && (
              <div className="border border-[#262630] bg-[#121216] p-2.5 flex flex-col gap-1.5 text-[10px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[#FACC15] font-bold uppercase tracking-wider">
                    &lt;{selectedFinding.elementName}&gt;{' '}
                    {selectedFinding.attributeName
                      ? `[${selectedFinding.attributeName}]`
                      : ''}
                    {selectedFinding.confidence
                      ? ` • ${selectedFinding.confidence} CONFIDENCE`
                      : ''}
                  </span>
                  {selectedFinding.mitigable &&
                    selectedFinding.status === 'ACTIVE' && (
                      <button
                        type="button"
                        onClick={() =>
                          void handleNeutralizeFinding(selectedFinding.id)
                        }
                        className="badge-edgy inline-flex items-center gap-1 px-2 py-0.5 bg-[#FACC15] text-[#0A0A0C] font-bold uppercase tracking-wider cursor-pointer hover:bg-[#FDE047]"
                      >
                        <ShieldCheck className="w-3 h-3" />
                        Neutralize
                      </button>
                    )}
                </div>
                <div className="text-[#F4F4F6]/90 break-all bg-[#0A0A0C] border border-[#262630] px-2 py-1">
                  {selectedFinding.detectedValue}
                </div>
                <p className="text-[#8A8A9E] leading-relaxed">
                  {selectedFinding.explanation}
                </p>
              </div>
            )}

            {mitigationHistory.length > 0 && (
              <div className="text-[9.5px] text-[#8A8A9E] px-0.5">
                Mitigation log: {mitigationHistory.filter((m) => m.succeeded).length}{' '}
                neutralized, {mitigationHistory.length} total actions.
              </div>
            )}
          </section>
        )}
      </section>
    </main>
  );
}

export default App;
