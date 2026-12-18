import type {
  DetectionRule,
  DetectionRuleContext,
  Finding,
  Severity,
} from '../types';
import {
  createFindingId,
  hasSuspiciousJsSignature,
  truncateValue,
} from '../utils';

export const embeddedHtmlRule: DetectionRule = {
  id: 'embedded-html-iframe',
  category: 'EMBEDDED_HTML_IFRAME',
  evaluateElement(element: Element, ctx: DetectionRuleContext): Finding[] {
    const findings: Finding[] = [];
    const tag = element.tagName.toLowerCase();

    if (tag === 'iframe') {
      const srcdoc = element.getAttribute('srcdoc');
      if (srcdoc !== null) {
        const hasScriptOrHandler =
          /<script\b/i.test(srcdoc) ||
          /\bon[a-z]+\s*=/i.test(srcdoc) ||
          hasSuspiciousJsSignature(srcdoc);

        const severity: Severity = hasScriptOrHandler ? 'CRITICAL' : 'MEDIUM';
        findings.push({
          id: createFindingId('EMBEDDED_HTML_IFRAME', element, 'srcdoc', srcdoc),
          category: 'EMBEDDED_HTML_IFRAME',
          threatType: 'Iframe srcdoc injection',
          elementName: tag,
          attributeName: 'srcdoc',
          detectedValue: truncateValue(srcdoc || '(empty)'),
          severity,
          timestamp: ctx.timestamp,
          pageUrl: ctx.pageUrl,
          explanation: hasScriptOrHandler
            ? 'Iframe "srcdoc" contains inline script or event handler markup.'
            : 'Iframe uses inline "srcdoc" HTML content; verify it is not derived from untrusted input.',
          status: 'NEEDS ATTENTION',
          source: ctx.source,
          mitigable: false,
        });
      }

      const sandbox = element.getAttribute('sandbox');
      if (sandbox !== null) {
        const tokens = new Set(sandbox.toLowerCase().split(/\s+/).filter(Boolean));
        if (tokens.has('allow-scripts') && tokens.has('allow-same-origin')) {
          findings.push({
            id: createFindingId('EMBEDDED_HTML_IFRAME', element, 'sandbox', sandbox),
            category: 'EMBEDDED_HTML_IFRAME',
            threatType: 'Weak iframe sandbox',
            elementName: tag,
            attributeName: 'sandbox',
            detectedValue: truncateValue(sandbox),
            severity: 'HIGH',
            timestamp: ctx.timestamp,
            pageUrl: ctx.pageUrl,
            explanation:
              'Iframe sandbox combines "allow-scripts" and "allow-same-origin", allowing framed content to remove its own sandbox.',
            status: 'NEEDS ATTENTION',
            source: ctx.source,
            mitigable: false,
          });
        }
      }
    }

    if (tag === 'embed' || tag === 'object') {
      const typeAttr = element.getAttribute('type')?.trim().toLowerCase() ?? '';
      if (typeAttr === 'text/html' || typeAttr === 'image/svg+xml') {
        findings.push({
          id: createFindingId('EMBEDDED_HTML_IFRAME', element, 'type', typeAttr),
          category: 'EMBEDDED_HTML_IFRAME',
          threatType: `Active <${tag}> (${typeAttr})`,
          elementName: tag,
          attributeName: 'type',
          detectedValue: truncateValue(typeAttr),
          severity: 'HIGH',
          timestamp: ctx.timestamp,
          pageUrl: ctx.pageUrl,
          explanation: `<${tag}> embeds active "${typeAttr}" content which may execute scripts.`,
          status: 'NEEDS ATTENTION',
          source: ctx.source,
          mitigable: false,
        });
      }
    }

    return findings;
  },
};
