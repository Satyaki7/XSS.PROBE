import { neutralizeFindingOnElement } from './mitigator';
import { evaluateElementWithRules } from './rules';
import type {
  DetectionRuleContext,
  Finding,
  MitigationAction,
  MitigationConfig,
} from './types';

export interface DomMonitorOptions {
  pageUrl: string;
  getMitigationConfig: () => MitigationConfig;
  knownFindingIds: Set<string>;
  elementRegistry: Map<string, WeakRef<Element>>;
  onNewFindings: (
    findings: Finding[],
    mitigationActions: MitigationAction[],
  ) => void;
}

export class DomMutationMonitor {
  private observer: MutationObserver | null = null;
  private pendingElements = new Set<Element>();
  private flushTimer: number | null = null;
  private options: DomMonitorOptions;

  constructor(options: DomMonitorOptions) {
    this.options = options;
  }

  public start(root: Node): void {
    if (this.observer) return; // Prevent duplicate registration

    this.observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type === 'attributes' && mutation.target instanceof Element) {
          this.pendingElements.add(mutation.target);
        } else if (mutation.type === 'childList') {
          mutation.addedNodes.forEach((node) => {
            if (node instanceof Element) {
              this.collectSubtree(node);
            }
          });
        }
      }

      if (this.pendingElements.size > 0 && this.flushTimer === null) {
        this.flushTimer = window.setTimeout(() => this.flush(), 150);
      }
    });

    this.observer.observe(root, {
      childList: true,
      subtree: true,
      attributes: true,
    });
  }

  public stop(): void {
    if (this.flushTimer !== null) {
      window.clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.observer) {
      this.observer.disconnect();
      this.observer = null;
    }
    this.pendingElements.clear();
  }

  public isActive(): boolean {
    return this.observer !== null;
  }

  public updatePageUrl(pageUrl: string): void {
    this.options.pageUrl = pageUrl;
  }

  private collectSubtree(root: Element): void {
    this.pendingElements.add(root);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    let node = walker.nextNode();
    while (node) {
      this.pendingElements.add(node as Element);
      node = walker.nextNode();
    }
  }

  private flush(): void {
    this.flushTimer = null;
    if (this.pendingElements.size === 0) return;

    const batch = Array.from(this.pendingElements);
    this.pendingElements.clear();

    const ctx: DetectionRuleContext = {
      pageUrl: this.options.pageUrl,
      timestamp: Date.now(),
      source: 'mutation',
    };

    const config = this.options.getMitigationConfig();
    const newFindings: Finding[] = [];
    const newActions: MitigationAction[] = [];
    let removals = 0;

    for (const el of batch) {
      if (!el.isConnected) continue;
      const detected = evaluateElementWithRules(el, ctx);
      for (const finding of detected) {
        if (this.options.knownFindingIds.has(finding.id)) continue;
        this.options.knownFindingIds.add(finding.id);
        this.options.elementRegistry.set(finding.id, new WeakRef(el));

        if (config.enabled && removals < config.maxRemovalsPerPass) {
          const { updatedFinding, action } = neutralizeFindingOnElement(
            el,
            finding,
            config,
          );
          newFindings.push(updatedFinding);
          if (action) {
            newActions.push(action);
            if (action.succeeded) removals += 1;
          }
        } else {
          newFindings.push(finding);
        }
      }
    }

    if (newFindings.length > 0) {
      this.options.onNewFindings(newFindings, newActions);
    }
  }
}
