import type {
  ConfidenceLevel,
  MitigationStatus,
  Severity,
} from './types';
import {
  extractNormalizedProtocol,
  hasSuspiciousJsSignature,
  truncateValue,
} from './utils';

export type PreventiveAction = 'block' | 'observe' | 'allow';

export type PreventiveApiName =
  | 'Element.prototype.innerHTML'
  | 'Element.prototype.outerHTML'
  | 'Element.prototype.insertAdjacentHTML'
  | 'Document.prototype.write'
  | 'Document.prototype.writeln';

export interface PreventiveAnalysisResult {
  action: PreventiveAction;
  status: MitigationStatus;
  severity: Severity;
  confidence: ConfidenceLevel;
  threatType: string;
  matchedPattern: string;
  reason: string;
}

const AUTO_TRIGGER_HANDLERS = new Set([
  'onerror',
  'onload',
  'onloadstart',
  'onloadeddata',
  'onloadedmetadata',
  'oncanplay',
  'onfocus',
  'onfocusin',
  'onanimationstart',
  'onanimationend',
  'onanimationiteration',
  'onwebkitanimationstart',
  'onwebkitanimationend',
  'ontransitionend',
  'ontransitionstart',
  'onbeforetoggle',
  'ontoggle',
  'onbegin',
  'onend',
  'onrepeat',
  'onpageshow',
  'onpagereveal',
  'onbeforematch',
]);

const URL_ATTRIBUTES = [
  'href',
  'src',
  'action',
  'formaction',
  'xlink:href',
  'data',
  'poster',
];

const ACTIVE_DATA_MIME =
  /^data:\s*(?:text\/html|application\/xhtml\+xml|image\/svg\+xml|text\/javascript|application\/javascript)/i;

const SVG_ANIMATION_TAGS = new Set([
  'animate',
  'animatemotion',
  'animatetransform',
  'set',
]);

let sharedParser: DOMParser | null = null;

function getParser(): DOMParser {
  if (!sharedParser) {
    sharedParser = new DOMParser();
  }
  return sharedParser;
}

export function analyzeIncomingHtml(
  rawHtml: string,
  apiName: PreventiveApiName,
  targetTag: string,
): PreventiveAnalysisResult {
  if (!rawHtml || !rawHtml.includes('<')) {
    return {
      action: 'allow',
      status: 'ACTIVE',
      severity: 'LOW',
      confidence: 'LOW',
      threatType: '',
      matchedPattern: '',
      reason: '',
    };
  }

  let doc: Document;
  try {
    doc = getParser().parseFromString(rawHtml, 'text/html');
  } catch {
    return {
      action: 'allow',
      status: 'ACTIVE',
      severity: 'LOW',
      confidence: 'LOW',
      threatType: '',
      matchedPattern: '',
      reason: '',
    };
  }

  const elements: Element[] = [
    ...Array.from(doc.head?.querySelectorAll('*') ?? []),
    ...Array.from(doc.body?.querySelectorAll('*') ?? []),
  ];

  let observedCandidate: PreventiveAnalysisResult | null = null;

  for (const el of elements) {
    const tag = el.tagName.toLowerCase();

    // 1. Executable <script> injection
    if (tag === 'script') {
      const snippet = truncateValue(
        el.outerHTML || el.textContent || '<script>',
        140,
      );
      return {
        action: 'block',
        status: 'BLOCKED',
        severity: 'CRITICAL',
        confidence: 'HIGH',
        threatType: `Blocked <script> via ${apiName}`,
        matchedPattern: snippet,
        reason: `Blocked ${apiName} on <${targetTag}> because the incoming HTML contains an executable <script> element.`,
      };
    }

    // 2. Inline event handler attributes
    for (const attr of Array.from(el.attributes)) {
      const attrName = attr.name.toLowerCase();
      if (!attrName.startsWith('on') || attrName.length <= 2) continue;
      if (!/^on[a-z0-9_:-]+$/.test(attrName)) continue;

      const val = (attr.value ?? '').trim();
      const hasJsSig = hasSuspiciousJsSignature(val);
      const isAutoTrigger =
        AUTO_TRIGGER_HANDLERS.has(attrName) ||
        (el.hasAttribute('autofocus') &&
          (attrName === 'onfocus' || attrName === 'onfocusin'));

      if (isAutoTrigger || hasJsSig) {
        return {
          action: 'block',
          status: 'BLOCKED',
          severity: isAutoTrigger && hasJsSig ? 'CRITICAL' : 'HIGH',
          confidence: 'HIGH',
          threatType: `Blocked ${attrName} via ${apiName}`,
          matchedPattern: truncateValue(`<${tag} ${attrName}="${val}">`, 140),
          reason: `Blocked ${apiName} on <${targetTag}> due to high-confidence inline event handler "${attrName}" on <${tag}>.`,
        };
      }

      if (!observedCandidate) {
        observedCandidate = {
          action: 'observe',
          status: 'NEEDS ATTENTION',
          severity: 'LOW',
          confidence: 'LOW',
          threatType: `Inline ${attrName} via ${apiName}`,
          matchedPattern: truncateValue(`<${tag} ${attrName}="${val}">`, 140),
          reason: `Observed inline "${attrName}" handler inserted via ${apiName} on <${targetTag}>; allowed to preserve legitimate UI behavior.`,
        };
      }
    }

    // 3. Dangerous URL schemes
    for (const urlAttr of URL_ATTRIBUTES) {
      const rawUrl = el.getAttribute(urlAttr);
      if (rawUrl === null) continue;
      const proto = extractNormalizedProtocol(rawUrl);
      if (!proto) continue;

      const trimmedUrl = rawUrl.trim();
      if (proto === 'javascript' || proto === 'vbscript') {
        const afterColon = trimmedUrl.replace(/^[^:]*:/, '').trim();
        const isBenignStub =
          afterColon === '' ||
          afterColon === ';' ||
          /^void\s*\(\s*0\s*\)\s*;?$/i.test(afterColon);

        if (!isBenignStub) {
          return {
            action: 'block',
            status: 'BLOCKED',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            threatType: `Blocked ${proto}: URI via ${apiName}`,
            matchedPattern: truncateValue(
              `<${tag} ${urlAttr}="${trimmedUrl}">`,
              140,
            ),
            reason: `Blocked ${apiName} on <${targetTag}> because <${tag} ${urlAttr}> uses an executable "${proto}:" URI scheme.`,
          };
        }

        if (!observedCandidate) {
          observedCandidate = {
            action: 'observe',
            status: 'NEEDS ATTENTION',
            severity: 'MEDIUM',
            confidence: 'LOW',
            threatType: `${proto}: stub via ${apiName}`,
            matchedPattern: truncateValue(
              `<${tag} ${urlAttr}="${trimmedUrl}">`,
              140,
            ),
            reason: `Observed legacy "${proto}:" stub inserted via ${apiName} on <${targetTag}>.`,
          };
        }
      } else if (
        proto === 'data' &&
        ACTIVE_DATA_MIME.test(trimmedUrl.replace(/[\u0000-\u0020]+/g, ''))
      ) {
        return {
          action: 'block',
          status: 'BLOCKED',
          severity: 'CRITICAL',
          confidence: 'HIGH',
          threatType: `Blocked data: URI via ${apiName}`,
          matchedPattern: truncateValue(
            `<${tag} ${urlAttr}="${trimmedUrl}">`,
            140,
          ),
          reason: `Blocked ${apiName} on <${targetTag}> because <${tag} ${urlAttr}> embeds an executable "data:" URI.`,
        };
      }
    }

    // 4. Suspicious SVG animation / foreignObject patterns
    if (SVG_ANIMATION_TAGS.has(tag)) {
      const targetAttr = el.getAttribute('attributeName')?.trim().toLowerCase();
      const toVal = el.getAttribute('to') ?? el.getAttribute('values') ?? '';
      const proto = extractNormalizedProtocol(toVal);
      if (
        targetAttr &&
        (targetAttr.startsWith('on') ||
          proto === 'javascript' ||
          proto === 'data')
      ) {
        return {
          action: 'block',
          status: 'BLOCKED',
          severity: 'CRITICAL',
          confidence: 'HIGH',
          threatType: `Blocked SVG <${tag}> via ${apiName}`,
          matchedPattern: truncateValue(el.outerHTML, 140),
          reason: `Blocked ${apiName} on <${targetTag}> because SVG <${tag}> animates "${targetAttr}" toward an executable value.`,
        };
      }
    }

    if (tag === 'foreignobject' && el.closest('svg')) {
      const inner = el.innerHTML;
      if (/<script\b/i.test(inner) || /\bon[a-z]+\s*=/i.test(inner)) {
        return {
          action: 'block',
          status: 'BLOCKED',
          severity: 'HIGH',
          confidence: 'HIGH',
          threatType: `Blocked SVG <foreignObject> via ${apiName}`,
          matchedPattern: truncateValue(el.outerHTML, 140),
          reason: `Blocked ${apiName} on <${targetTag}> due to executable markup inside SVG <foreignObject>.`,
        };
      }
    }

    // 5. iframe[srcdoc] with executable markup
    if (tag === 'iframe') {
      const srcdoc = el.getAttribute('srcdoc');
      if (
        srcdoc !== null &&
        (/<script\b/i.test(srcdoc) ||
          /\bon[a-z]+\s*=/i.test(srcdoc) ||
          hasSuspiciousJsSignature(srcdoc))
      ) {
        return {
          action: 'block',
          status: 'BLOCKED',
          severity: 'CRITICAL',
          confidence: 'HIGH',
          threatType: `Blocked iframe[srcdoc] via ${apiName}`,
          matchedPattern: truncateValue(el.outerHTML, 140),
          reason: `Blocked ${apiName} on <${targetTag}> because <iframe srcdoc> contains inline script or event handler markup.`,
        };
      }
    }

    // 6. Meta refresh with script URI
    if (tag === 'meta') {
      const httpEquiv = el.getAttribute('http-equiv')?.trim().toLowerCase();
      const content = el.getAttribute('content') ?? '';
      if (httpEquiv === 'refresh' && content) {
        const urlMatch = content.match(/url\s*=\s*(['"]?)(.+)\1/i);
        const proto = extractNormalizedProtocol(urlMatch?.[2]?.trim() ?? '');
        if (proto === 'javascript' || proto === 'data' || proto === 'vbscript') {
          return {
            action: 'block',
            status: 'BLOCKED',
            severity: 'HIGH',
            confidence: 'HIGH',
            threatType: `Blocked meta refresh via ${apiName}`,
            matchedPattern: truncateValue(el.outerHTML, 140),
            reason: `Blocked ${apiName} on <${targetTag}> because <meta http-equiv="refresh"> targets a "${proto}:" URI.`,
          };
        }
      }
    }
  }

  return (
    observedCandidate ?? {
      action: 'allow',
      status: 'ACTIVE',
      severity: 'LOW',
      confidence: 'LOW',
      threatType: '',
      matchedPattern: '',
      reason: '',
    }
  );
}
