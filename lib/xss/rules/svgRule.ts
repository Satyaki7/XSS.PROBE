import type {
  DetectionRule,
  DetectionRuleContext,
  Finding,
} from '../types';
import {
  createFindingId,
  extractNormalizedProtocol,
  hasSuspiciousJsSignature,
  truncateValue,
} from '../utils';

const SVG_ANIMATION_TAGS = new Set([
  'animate',
  'animatemotion',
  'animatetransform',
  'set',
]);

const SVG_ANIMATION_EVENTS = ['onbegin', 'onend', 'onrepeat'];

const DANGEROUS_ANIMATED_ATTRS = new Set([
  'href',
  'xlink:href',
  'src',
  'action',
  'formaction',
]);

export const svgRule: DetectionRule = {
  id: 'svg-pattern',
  category: 'SVG_PATTERN',
  evaluateElement(element: Element, ctx: DetectionRuleContext): Finding[] {
    const findings: Finding[] = [];
    const tag = element.tagName.toLowerCase();

    // 1. <script> nested inside <svg>
    if (tag === 'script' && element.closest('svg')) {
      const content = element.textContent?.trim() || element.getAttribute('src') || '(inline)';
      findings.push({
        id: createFindingId('SVG_PATTERN', element, 'script', content),
        category: 'SVG_PATTERN',
        threatType: 'Embedded <svg><script>',
        elementName: tag,
        detectedValue: truncateValue(content),
        severity: 'CRITICAL',
        timestamp: ctx.timestamp,
        pageUrl: ctx.pageUrl,
        explanation:
          'A <script> element is embedded inside an <svg> container, a common vector for SVG-based XSS.',
        status: 'ACTIVE',
        source: ctx.source,
        mitigable: false,
      });
    }

    // 2. SVG animation elements with timing event handlers or dangerous attributeName targets
    if (SVG_ANIMATION_TAGS.has(tag)) {
      for (const evt of SVG_ANIMATION_EVENTS) {
        const val = element.getAttribute(evt);
        if (val !== null) {
          const hasSig = hasSuspiciousJsSignature(val);
          findings.push({
            id: createFindingId('SVG_PATTERN', element, evt, val),
            category: 'SVG_PATTERN',
            threatType: `SVG <${tag}> ${evt}`,
            elementName: tag,
            attributeName: evt,
            detectedValue: truncateValue(val || '(empty)'),
            severity: hasSig ? 'CRITICAL' : 'HIGH',
            timestamp: ctx.timestamp,
            pageUrl: ctx.pageUrl,
            explanation: `SVG animation element <${tag}> defines "${evt}", which can execute JavaScript when animation timing triggers.`,
            status: 'ACTIVE',
            source: ctx.source,
            mitigable: true,
          });
        }
      }

      const targetAttr = element.getAttribute('attributeName')?.trim().toLowerCase();
      const toVal = element.getAttribute('to') ?? element.getAttribute('values') ?? '';
      if (
        targetAttr &&
        (DANGEROUS_ANIMATED_ATTRS.has(targetAttr) || targetAttr.startsWith('on'))
      ) {
        const proto = extractNormalizedProtocol(toVal);
        const isDangerousTarget =
          proto === 'javascript' ||
          proto === 'data' ||
          targetAttr.startsWith('on');

        if (isDangerousTarget) {
          findings.push({
            id: createFindingId(
              'SVG_PATTERN',
              element,
              'attributeName',
              `${targetAttr}=${toVal}`,
            ),
            category: 'SVG_PATTERN',
            threatType: `SVG <${tag}> mutating ${targetAttr}`,
            elementName: tag,
            attributeName: 'attributeName',
            detectedValue: truncateValue(`${targetAttr} -> ${toVal}`),
            severity: 'CRITICAL',
            timestamp: ctx.timestamp,
            pageUrl: ctx.pageUrl,
            explanation: `SVG <${tag}> animates "${targetAttr}" toward a scriptable value.`,
            status: 'NEEDS ATTENTION',
            source: ctx.source,
            mitigable: false,
          });
        }
      }
    }

    // 3. <foreignObject> inside <svg>
    if (tag === 'foreignobject' && element.closest('svg')) {
      findings.push({
        id: createFindingId('SVG_PATTERN', element, 'foreignObject', element.innerHTML.slice(0, 80)),
        category: 'SVG_PATTERN',
        threatType: 'SVG <foreignObject>',
        elementName: tag,
        detectedValue: truncateValue(element.innerHTML || '(empty)'),
        severity: 'MEDIUM',
        timestamp: ctx.timestamp,
        pageUrl: ctx.pageUrl,
        explanation:
          'SVG <foreignObject> embeds arbitrary HTML inside an SVG namespace, which can bypass naive HTML sanitizers.',
        status: 'NEEDS ATTENTION',
        source: ctx.source,
        mitigable: false,
      });
    }

    return findings;
  },
};
