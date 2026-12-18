import { domPatternRule } from './rules/domPatternRule';
import { embeddedHtmlRule } from './rules/embeddedHtmlRule';
import { eventHandlerRule } from './rules/eventHandlerRule';
import { postMessageRule } from './rules/postMessageRule';
import { svgRule } from './rules/svgRule';
import { urlSchemeRule } from './rules/urlSchemeRule';
import { neutralizeFindingOnElement } from './mitigator';
import type {
  DetectionRule,
  DetectionRuleContext,
  Finding,
  MitigationAction,
  MitigationConfig,
  ScanProgressPayload,
  Severity,
} from './types';

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

export interface DomScanOutput {
  findings: Finding[];
  mitigationHistory: MitigationAction[];
  scannedElements: number;
  elementRegistry: Map<string, WeakRef<Element>>;
}

function collectElements(root: Element): Element[] {
  const elements: Element[] = [root];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
  let node = walker.nextNode();
  while (node) {
    elements.push(node as Element);
    node = walker.nextNode();
  }
  return elements;
}

function runRulesOnElements(
  elements: Element[],
  rules: DetectionRule[],
  ctx: DetectionRuleContext,
  findingMap: Map<string, Finding>,
  elementRegistry: Map<string, WeakRef<Element>>,
): void {
  for (const el of elements) {
    for (const rule of rules) {
      try {
        const findings = rule.evaluateElement(el, ctx);
        for (const finding of findings) {
          if (!findingMap.has(finding.id)) {
            findingMap.set(finding.id, finding);
            elementRegistry.set(finding.id, new WeakRef(el));
          }
        }
      } catch {
        // Safely ignore malformed elements/attributes
      }
    }
  }
}

export function sortFindingsBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (rankDiff !== 0) return rankDiff;
    return b.timestamp - a.timestamp;
  });
}

export async function runInitialDomScan(
  root: Element,
  pageUrl: string,
  mitigationConfig: MitigationConfig,
  onProgress?: (progress: ScanProgressPayload) => void,
): Promise<DomScanOutput> {
  const totalSteps = 5;
  const emit = (step: number, percent: number, label: string) => {
    onProgress?.({ step, totalSteps, percent, label });
  };

  // Step 1: Collect DOM elements
  emit(1, 15, '> Inspecting DOM elements and attributes...');
  const elements = collectElements(root);
  const ctx: DetectionRuleContext = {
    pageUrl,
    timestamp: Date.now(),
    source: 'initial',
  };

  const findingMap = new Map<string, Finding>();
  const elementRegistry = new Map<string, WeakRef<Element>>();

  // Yield to macrotask queue so progress updates can flush cleanly
  await Promise.resolve();

  // Step 2: Inline event handlers and URL schemes
  emit(2, 40, '> Analyzing inline event handlers and URL schemes...');
  runRulesOnElements(
    elements,
    [eventHandlerRule, urlSchemeRule],
    ctx,
    findingMap,
    elementRegistry,
  );
  await Promise.resolve();

  // Step 3: SVG and embedded HTML patterns
  emit(3, 65, '> Checking SVG and embedded HTML patterns...');
  runRulesOnElements(
    elements,
    [svgRule, embeddedHtmlRule],
    ctx,
    findingMap,
    elementRegistry,
  );
  await Promise.resolve();

  // Step 4: Suspicious DOM & postMessage patterns + optional conservative mitigation
  emit(4, 85, '> Analyzing suspicious DOM & postMessage patterns...');
  runRulesOnElements(
    elements,
    [domPatternRule, postMessageRule],
    ctx,
    findingMap,
    elementRegistry,
  );

  const mitigationHistory: MitigationAction[] = [];
  if (mitigationConfig.enabled) {
    let removals = 0;
    for (const [id, finding] of findingMap.entries()) {
      if (removals >= mitigationConfig.maxRemovalsPerPass) break;
      const el = elementRegistry.get(id)?.deref();
      if (!el) continue;

      const { updatedFinding, action } = neutralizeFindingOnElement(
        el,
        finding,
        mitigationConfig,
      );
      findingMap.set(id, updatedFinding);
      if (action) {
        mitigationHistory.push(action);
        if (action.succeeded) removals += 1;
      }
    }
  }
  await Promise.resolve();

  // Step 5: Compile findings
  emit(5, 100, '> Compiling detection findings...');
  const findings = sortFindingsBySeverity(Array.from(findingMap.values()));

  return {
    findings,
    mitigationHistory,
    scannedElements: elements.length,
    elementRegistry,
  };
}
