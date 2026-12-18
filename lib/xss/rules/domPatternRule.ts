import type {
  DetectionRule,
  DetectionRuleContext,
  Finding,
} from '../types';
import {
  createFindingId,
  extractNormalizedProtocol,
  truncateValue,
} from '../utils';

const SUSPICIOUS_CUSTOM_OR_LEGACY_TAGS = new Set([
  'xss',
  'a2',
  'img2',
  'iframe2',
  'image2',
  'image3',
  'input2',
  'input3',
  'input4',
  'audio2',
  'video2',
]);

export const domPatternRule: DetectionRule = {
  id: 'suspicious-dom-pattern',
  category: 'SUSPICIOUS_DOM_PATTERN',
  evaluateElement(element: Element, ctx: DetectionRuleContext): Finding[] {
    const findings: Finding[] = [];
    const tag = element.tagName.toLowerCase();

    // 1. Meta refresh with dangerous URL scheme
    if (tag === 'meta') {
      const httpEquiv = element.getAttribute('http-equiv')?.trim().toLowerCase();
      const content = element.getAttribute('content') ?? '';
      if (httpEquiv === 'refresh' && content) {
        const urlMatch = content.match(/url\s*=\s*(['"]?)(.+)\1/i);
        const targetUrl = urlMatch?.[2]?.trim() ?? '';
        const proto = extractNormalizedProtocol(targetUrl);
        if (proto === 'javascript' || proto === 'data' || proto === 'vbscript') {
          findings.push({
            id: createFindingId('SUSPICIOUS_DOM_PATTERN', element, 'content', content),
            category: 'SUSPICIOUS_DOM_PATTERN',
            threatType: 'Meta refresh script URI',
            elementName: tag,
            attributeName: 'content',
            detectedValue: truncateValue(content),
            severity: 'HIGH',
            timestamp: ctx.timestamp,
            pageUrl: ctx.pageUrl,
            explanation: `<meta http-equiv="refresh"> references a "${proto}:" URI.`,
            status: 'NEEDS ATTENTION',
            source: ctx.source,
            mitigable: false,
          });
        }
      }
    }

    // 2. <base href> hijacking check
    if (tag === 'base') {
      const href = element.getAttribute('href');
      if (href) {
        const proto = extractNormalizedProtocol(href);
        let isCrossOrigin = false;
        try {
          const resolved = new URL(href, ctx.pageUrl);
          const pageOrigin = new URL(ctx.pageUrl).origin;
          isCrossOrigin = resolved.origin !== pageOrigin;
        } catch {
          isCrossOrigin = true;
        }

        if (proto === 'javascript' || proto === 'data' || isCrossOrigin) {
          findings.push({
            id: createFindingId('SUSPICIOUS_DOM_PATTERN', element, 'href', href),
            category: 'SUSPICIOUS_DOM_PATTERN',
            threatType: 'Suspicious <base> href',
            elementName: tag,
            attributeName: 'href',
            detectedValue: truncateValue(href),
            severity: proto === 'javascript' ? 'CRITICAL' : 'HIGH',
            timestamp: ctx.timestamp,
            pageUrl: ctx.pageUrl,
            explanation:
              'A <base href> element points to a cross-origin or scriptable URL, which can hijack relative script/link URLs.',
            status: 'NEEDS ATTENTION',
            source: ctx.source,
            mitigable: false,
          });
        }
      }
    }

    // 3. Non-standard / synthetic XSS probe tags
    if (SUSPICIOUS_CUSTOM_OR_LEGACY_TAGS.has(tag)) {
      findings.push({
        id: createFindingId('SUSPICIOUS_DOM_PATTERN', element, undefined, tag),
        category: 'SUSPICIOUS_DOM_PATTERN',
        threatType: `Unusual tag <${tag}>`,
        elementName: tag,
        detectedValue: truncateValue(element.outerHTML.slice(0, 120)),
        severity: 'MEDIUM',
        timestamp: ctx.timestamp,
        pageUrl: ctx.pageUrl,
        explanation: `Non-standard HTML tag <${tag}> detected; frequently used in DOM XSS filter-bypass probes.`,
        status: 'NEEDS ATTENTION',
        source: ctx.source,
        mitigable: false,
      });
    }

    // 4. Declarative Shadow DOM template with inline script or handlers
    if (tag === 'template' && element.hasAttribute('shadowrootmode')) {
      const html = element.innerHTML;
      if (/<script\b/i.test(html) || /\bon[a-z]+\s*=/i.test(html)) {
        findings.push({
          id: createFindingId('SUSPICIOUS_DOM_PATTERN', element, 'shadowrootmode', html.slice(0, 80)),
          category: 'SUSPICIOUS_DOM_PATTERN',
          threatType: 'Declarative Shadow DOM script',
          elementName: tag,
          attributeName: 'shadowrootmode',
          detectedValue: truncateValue(html),
          severity: 'HIGH',
          timestamp: ctx.timestamp,
          pageUrl: ctx.pageUrl,
          explanation:
            'A <template shadowrootmode> element contains inline script or event handler markup.',
          status: 'NEEDS ATTENTION',
          source: ctx.source,
          mitigable: false,
        });
      }
    }

    return findings;
  },
};
