import type {
  DetectionRule,
  DetectionRuleContext,
  Finding,
  MitigationStatus,
  Severity,
} from '../types';
import {
  createFindingId,
  hasSuspiciousJsSignature,
  truncateValue,
} from '../utils';

/**
 * Event handlers that can fire automatically without explicit user interaction
 * (e.g. on resource error, load, autofocus, CSS transition/animation, or popover toggle).
 */
const AUTO_TRIGGER_HANDLERS = new Set([
  'onerror',
  'onload',
  'onloadstart',
  'onloadeddata',
  'onloadedmetadata',
  'oncanplay',
  'oncanplaythrough',
  'onfocus',
  'onfocusin',
  'onblur',
  'onpageshow',
  'onpagereveal',
  'onpageswap',
  'onhashchange',
  'onpopstate',
  'onanimationstart',
  'onanimationend',
  'onanimationiteration',
  'onanimationcancel',
  'onwebkitanimationstart',
  'onwebkitanimationend',
  'onwebkitanimationiteration',
  'ontransitionend',
  'ontransitionstart',
  'ontransitionrun',
  'ontransitioncancel',
  'onwebkittransitionend',
  'onbeforetoggle',
  'ontoggle',
  'onbeforematch',
  'oncontentvisibilityautostatechange',
  'onslotchange',
  'onunhandledrejection',
]);

const SVG_ANIMATION_TAGS = new Set([
  'animate',
  'animatemotion',
  'animatetransform',
  'set',
]);

const SVG_ANIMATION_EVENTS = new Set(['onbegin', 'onend', 'onrepeat']);

const INTERACTIVE_ELEMENTS = new Set([
  'a',
  'button',
  'input',
  'select',
  'textarea',
  'form',
  'label',
  'summary',
]);

export const eventHandlerRule: DetectionRule = {
  id: 'inline-event-handler',
  category: 'INLINE_EVENT_HANDLER',
  evaluateElement(element: Element, ctx: DetectionRuleContext): Finding[] {
    const findings: Finding[] = [];
    const tag = element.tagName.toLowerCase();

    for (const attr of Array.from(element.attributes)) {
      const attrName = attr.name.toLowerCase();
      if (!attrName.startsWith('on') || attrName.length <= 2) continue;
      if (!/^on[a-z0-9_:-]+$/.test(attrName)) continue;

      // Let svgRule handle SVG animation timing handlers to avoid duplicate findings
      if (SVG_ANIMATION_TAGS.has(tag) && SVG_ANIMATION_EVENTS.has(attrName)) {
        continue;
      }

      const rawValue = attr.value ?? '';
      const trimmedValue = rawValue.trim();
      const hasJsSig = hasSuspiciousJsSignature(trimmedValue);
      const isAutoTrigger = AUTO_TRIGGER_HANDLERS.has(attrName);
      const hasAutofocus = element.hasAttribute('autofocus');

      let severity: Severity = 'LOW';
      let status: MitigationStatus = 'NEEDS ATTENTION';
      let mitigable = false;
      let reason = `Inline "${attrName}" handler detected on <${tag}>.`;

      if (hasJsSig && (isAutoTrigger || hasAutofocus || tag === 'img' || tag === 'svg' || tag === 'iframe' || tag === 'body')) {
        severity = 'CRITICAL';
        status = 'ACTIVE';
        mitigable = true;
        reason = `Auto-triggering "${attrName}" handler on <${tag}> contains suspicious JavaScript execution pattern.`;
      } else if (hasJsSig) {
        severity = 'HIGH';
        status = 'ACTIVE';
        mitigable = true;
        reason = `Inline "${attrName}" handler on <${tag}> contains suspicious JavaScript calls.`;
      } else if (isAutoTrigger && (attrName === 'onerror' || attrName === 'onload' || hasAutofocus)) {
        severity = 'HIGH';
        status = 'ACTIVE';
        mitigable = true;
        reason = `Auto-triggering "${attrName}" attribute on <${tag}> can execute script without user interaction.`;
      } else if (isAutoTrigger) {
        severity = 'MEDIUM';
        status = 'ACTIVE';
        mitigable = true;
        reason = `Inline "${attrName}" handler on <${tag}> may execute automatically on DOM/media lifecycle events.`;
      } else if (!INTERACTIVE_ELEMENTS.has(tag)) {
        severity = 'MEDIUM';
        status = 'NEEDS ATTENTION';
        mitigable = false;
        reason = `Inline "${attrName}" handler on non-interactive <${tag}> element warrants manual review.`;
      } else {
        severity = 'LOW';
        status = 'NEEDS ATTENTION';
        mitigable = false;
        reason = `Standard inline "${attrName}" handler on <${tag}>; requires manual review to confirm it is not user-controlled.`;
      }

      findings.push({
        id: createFindingId('INLINE_EVENT_HANDLER', element, attrName, trimmedValue),
        category: 'INLINE_EVENT_HANDLER',
        threatType: `Inline ${attrName} (<${tag}>)`,
        elementName: tag,
        attributeName: attrName,
        detectedValue: truncateValue(trimmedValue || '(empty)'),
        severity,
        timestamp: ctx.timestamp,
        pageUrl: ctx.pageUrl,
        explanation: `${reason} Heuristic check only; does not prove exploitability.`,
        status,
        source: ctx.source,
        mitigable,
      });
    }

    return findings;
  },
};
