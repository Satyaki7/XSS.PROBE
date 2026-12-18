import type {
  DetectionRule,
  DetectionRuleContext,
  Finding,
  MitigationStatus,
  Severity,
} from '../types';
import {
  createFindingId,
  extractNormalizedProtocol,
  truncateValue,
} from '../utils';

const URL_ATTRIBUTES = [
  'href',
  'src',
  'action',
  'formaction',
  'xlink:href',
  'data',
  'poster',
  'cite',
  'background',
];

const ACTIVE_DANGEROUS_DATA_MIME =
  /^data:\s*(?:text\/html|application\/xhtml\+xml|image\/svg\+xml|text\/javascript|application\/javascript)/i;

export const urlSchemeRule: DetectionRule = {
  id: 'dangerous-url-scheme',
  category: 'DANGEROUS_URL_SCHEME',
  evaluateElement(element: Element, ctx: DetectionRuleContext): Finding[] {
    const findings: Finding[] = [];
    const tag = element.tagName.toLowerCase();

    for (const attrName of URL_ATTRIBUTES) {
      const rawValue = element.getAttribute(attrName);
      if (rawValue === null) continue;

      const protocol = extractNormalizedProtocol(rawValue);
      if (!protocol) continue;

      const trimmed = rawValue.trim();

      if (protocol === 'javascript' || protocol === 'vbscript') {
        const afterColon = trimmed.replace(/^[^:]*:/, '').trim();
        const isBenignStub =
          afterColon === '' ||
          afterColon === ';' ||
          /^void\s*\(\s*0\s*\)\s*;?$/i.test(afterColon);

        const severity: Severity = isBenignStub ? 'MEDIUM' : 'CRITICAL';
        const status: MitigationStatus = isBenignStub
          ? 'NEEDS ATTENTION'
          : 'ACTIVE';
        const mitigable = !isBenignStub;

        findings.push({
          id: createFindingId('DANGEROUS_URL_SCHEME', element, attrName, trimmed),
          category: 'DANGEROUS_URL_SCHEME',
          threatType: `${protocol}: ${attrName} URI`,
          elementName: tag,
          attributeName: attrName,
          detectedValue: truncateValue(trimmed),
          severity,
          timestamp: ctx.timestamp,
          pageUrl: ctx.pageUrl,
          explanation: isBenignStub
            ? `Legacy "${protocol}:" stub in <${tag} ${attrName}>. Review to ensure it is not dynamically constructed.`
            : `Executable "${protocol}:" URI scheme detected in <${tag} ${attrName}> after protocol normalization.`,
          status,
          source: ctx.source,
          mitigable,
        });
      } else if (
        protocol === 'data' &&
        ACTIVE_DANGEROUS_DATA_MIME.test(trimmed.replace(/[\u0000-\u0020]+/g, ''))
      ) {
        const isHighRiskContainer =
          tag === 'iframe' ||
          tag === 'object' ||
          tag === 'embed' ||
          tag === 'script' ||
          tag === 'frame';

        findings.push({
          id: createFindingId('DANGEROUS_URL_SCHEME', element, attrName, trimmed),
          category: 'DANGEROUS_URL_SCHEME',
          threatType: `Executable data: URI (${attrName})`,
          elementName: tag,
          attributeName: attrName,
          detectedValue: truncateValue(trimmed),
          severity: isHighRiskContainer ? 'CRITICAL' : 'HIGH',
          timestamp: ctx.timestamp,
          pageUrl: ctx.pageUrl,
          explanation: `Active HTML/SVG/script "data:" URI detected in <${tag} ${attrName}>.`,
          status: 'ACTIVE',
          source: ctx.source,
          mitigable: true,
        });
      }
    }

    return findings;
  },
};
