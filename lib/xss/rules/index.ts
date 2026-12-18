import type { DetectionRule, DetectionRuleContext, Finding } from '../types';
import { domPatternRule } from './domPatternRule';
import { embeddedHtmlRule } from './embeddedHtmlRule';
import { eventHandlerRule } from './eventHandlerRule';
import { postMessageRule } from './postMessageRule';
import { svgRule } from './svgRule';
import { urlSchemeRule } from './urlSchemeRule';

export const DETECTION_RULES: DetectionRule[] = [
  eventHandlerRule,
  urlSchemeRule,
  svgRule,
  embeddedHtmlRule,
  domPatternRule,
  postMessageRule,
];

export function evaluateElementWithRules(
  element: Element,
  ctx: DetectionRuleContext,
  rules: DetectionRule[] = DETECTION_RULES,
): Finding[] {
  const results: Finding[] = [];
  for (const rule of rules) {
    try {
      const findings = rule.evaluateElement(element, ctx);
      if (findings.length > 0) {
        results.push(...findings);
      }
    } catch {
      // Never allow a malformed element or attribute to crash the scanner
    }
  }
  return results;
}
