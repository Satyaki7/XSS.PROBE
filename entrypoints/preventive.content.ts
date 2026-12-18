import {
  analyzeIncomingHtml,
  type PreventiveApiName,
} from '@/lib/xss/preventiveAnalyzer';
import type { Finding } from '@/lib/xss/types';
import { hashString } from '@/lib/xss/utils';

const PREVENTIVE_EVENT_NAME = '__xssprobe_preventive_finding__';
const PREVENTIVE_REPLAY_EVENT = '__xssprobe_request_replay__';
const PREVENTIVE_QUEUE_KEY = '__xssProbePreventiveQueue';
const PREVENTIVE_INIT_KEY = '__xssProbePreventiveInstalled';

export default defineContentScript({
  matches: ['http://*/*', 'https://*/*', 'file://*/*'],
  runAt: 'document_start',
  allFrames: true,
  world: 'MAIN',
  main() {
    const win = window as unknown as Record<string, unknown>;
    if (win[PREVENTIVE_INIT_KEY]) return;
    Object.defineProperty(win, PREVENTIVE_INIT_KEY, {
      value: true,
      configurable: false,
      enumerable: false,
      writable: false,
    });

    const queue: Finding[] = [];
    Object.defineProperty(win, PREVENTIVE_QUEUE_KEY, {
      value: queue,
      configurable: false,
      enumerable: false,
      writable: false,
    });

    const emittedIds = new Set<string>();

    window.addEventListener(PREVENTIVE_REPLAY_EVENT, () => {
      for (const finding of queue) {
        try {
          window.dispatchEvent(
            new CustomEvent(PREVENTIVE_EVENT_NAME, { detail: finding }),
          );
        } catch {
          // Ignore
        }
      }
    });

    const emitFinding = (
      apiName: PreventiveApiName,
      targetTag: string,
      analysis: ReturnType<typeof analyzeIncomingHtml>,
    ) => {
      const id = `prev_${hashString(`${apiName}|${targetTag}|${analysis.matchedPattern}`)}`;
      if (emittedIds.has(id)) return;
      emittedIds.add(id);

      const finding: Finding = {
        id,
        category: 'PREVENTIVE_DOM_BLOCK',
        threatType: analysis.threatType,
        elementName: targetTag,
        attributeName: apiName,
        detectedValue: analysis.matchedPattern,
        severity: analysis.severity,
        confidence: analysis.confidence,
        timestamp: Date.now(),
        pageUrl: window.location.href,
        explanation: analysis.reason,
        status: analysis.status,
        source: 'preventive',
        mitigable: false,
      };

      queue.push(finding);
      try {
        window.dispatchEvent(
          new CustomEvent(PREVENTIVE_EVENT_NAME, { detail: finding }),
        );
      } catch {
        // Ignore event dispatch failures
      }
    };

    const inspectAndDecide = (
      rawValue: unknown,
      apiName: PreventiveApiName,
      targetTag: string,
    ): boolean => {
      if (typeof rawValue !== 'string' && rawValue !== null && rawValue !== undefined) {
        // Coerce only when non-nullish (matches DOMString conversion)
        rawValue = String(rawValue);
      }
      if (typeof rawValue !== 'string' || rawValue.length === 0) {
        return true;
      }

      const analysis = analyzeIncomingHtml(rawValue, apiName, targetTag);
      if (analysis.action === 'block') {
        emitFinding(apiName, targetTag, analysis);
        return false; // Prevent original DOM API execution
      }

      if (analysis.action === 'observe') {
        emitFinding(apiName, targetTag, analysis);
      }

      return true;
    };

    // 1. Wrap Element.prototype.innerHTML & Element.prototype.outerHTML
    const wrapHtmlAccessor = (
      prop: 'innerHTML' | 'outerHTML',
      apiName: PreventiveApiName,
    ) => {
      const desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
      if (!desc || !desc.configurable || !desc.set || !desc.get) return;

      const origGet = desc.get;
      const origSet = desc.set;

      Object.defineProperty(Element.prototype, prop, {
        configurable: desc.configurable,
        enumerable: desc.enumerable,
        get() {
          return origGet.call(this);
        },
        set(value: string) {
          const targetTag =
            this instanceof Element ? this.tagName.toLowerCase() : 'element';
          const allowed = inspectAndDecide(value, apiName, targetTag);
          if (!allowed) {
            return;
          }
          origSet.call(this, value);
        },
      });
    };

    wrapHtmlAccessor('innerHTML', 'Element.prototype.innerHTML');
    wrapHtmlAccessor('outerHTML', 'Element.prototype.outerHTML');

    // 2. Wrap Element.prototype.insertAdjacentHTML
    const origInsertAdjacentHTML = Element.prototype.insertAdjacentHTML;
    if (typeof origInsertAdjacentHTML === 'function') {
      Element.prototype.insertAdjacentHTML = function (
        position: InsertPosition,
        text: string,
      ) {
        const targetTag =
          this instanceof Element ? this.tagName.toLowerCase() : 'element';
        const allowed = inspectAndDecide(
          text,
          'Element.prototype.insertAdjacentHTML',
          targetTag,
        );
        if (!allowed) {
          return;
        }
        return origInsertAdjacentHTML.call(this, position, text);
      };
    }

    // 3. Wrap Document.prototype.write & Document.prototype.writeln
    const wrapDocWrite = (
      method: 'write' | 'writeln',
      apiName: PreventiveApiName,
    ) => {
      const origMethod = Document.prototype[method];
      if (typeof origMethod !== 'function') return;

      Document.prototype[method] = function (...args: string[]) {
        const combined = args.map((a) => String(a)).join('');
        const allowed = inspectAndDecide(combined, apiName, 'document');
        if (!allowed) {
          return;
        }
        return origMethod.apply(this, args);
      };
    };

    wrapDocWrite('write', 'Document.prototype.write');
    wrapDocWrite('writeln', 'Document.prototype.writeln');
  },
});
