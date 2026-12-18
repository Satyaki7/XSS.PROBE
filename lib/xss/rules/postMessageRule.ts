import type {
  ConfidenceLevel,
  DetectionRule,
  DetectionRuleContext,
  Finding,
  MitigationStatus,
  Severity,
} from '../types';
import { createFindingId, truncateValue } from '../utils';

export type OriginValidationKind = 'strict' | 'weak' | 'none';
export type DataFlowKind = 'direct' | 'indirect' | 'colocated';

export interface PostMessageMatch {
  listenerLabel: string;
  sinks: string[];
  dataFlow: DataFlowKind;
  originValidation: OriginValidationKind;
  severity: Severity;
  confidence: ConfidenceLevel;
  status: MitigationStatus;
  snippet: string;
  explanation: string;
}

interface ExtractedHandler {
  label: string;
  paramName: string | null;
  destructuredData: boolean;
  destructuredOrigin: boolean;
  body: string;
}

const SINK_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'innerHTML', regex: /\.innerHTML\s*\+?=\s*([^;\n]+)/g },
  { name: 'outerHTML', regex: /\.outerHTML\s*\+?=\s*([^;\n]+)/g },
  {
    name: 'insertAdjacentHTML',
    regex: /\.insertAdjacentHTML\s*\(\s*[^,]+,\s*([^)]+)\)/g,
  },
  {
    name: 'document.write',
    regex: /\bdocument\s*\.\s*writeln?\s*\(([^)]+)\)/g,
  },
];

function extractBalancedBlock(source: string, openBraceIndex: number): string {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;

  for (let i = openBraceIndex; i < source.length; i += 1) {
    const ch = source[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === '`') inTemplate = false;
      continue;
    }

    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '`') inTemplate = true;
    else if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) {
        return source.slice(openBraceIndex, i + 1);
      }
    }
  }

  return source.slice(
    openBraceIndex,
    Math.min(source.length, openBraceIndex + 1200),
  );
}

function parseParamDescriptor(rawParam: string): {
  paramName: string | null;
  destructuredData: boolean;
  destructuredOrigin: boolean;
} {
  const trimmed = rawParam.trim();
  if (trimmed.startsWith('{')) {
    return {
      paramName: null,
      destructuredData: /\bdata\b/.test(trimmed),
      destructuredOrigin: /\borigin\b/.test(trimmed),
    };
  }
  const first = trimmed.split(',')[0]?.trim().replace(/^\(|\)$/g, '').trim();
  if (first && /^[a-zA-Z_$][\w$]*$/.test(first)) {
    return {
      paramName: first,
      destructuredData: false,
      destructuredOrigin: false,
    };
  }
  return { paramName: null, destructuredData: false, destructuredOrigin: false };
}

function findNamedFunctionBody(
  scriptText: string,
  fnName: string,
): ExtractedHandler | null {
  const fnDeclRegex = new RegExp(
    `function\\s+${fnName}\\s*\\(([^)]*)\\)\\s*\\{`,
  );
  const fnMatch = fnDeclRegex.exec(scriptText);
  if (fnMatch && fnMatch.index !== undefined) {
    const braceIdx = scriptText.indexOf('{', fnMatch.index);
    if (braceIdx !== -1) {
      const desc = parseParamDescriptor(fnMatch[1] ?? '');
      return {
        label: `addEventListener('message', ${fnName})`,
        ...desc,
        body: extractBalancedBlock(scriptText, braceIdx),
      };
    }
  }

  const varFnRegex = new RegExp(
    `(?:const|let|var)\\s+${fnName}\\s*=\\s*(?:async\\s*)?(?:function\\s*)?\\(([^)]*)\\)\\s*(?:=>)?\\s*\\{`,
  );
  const varMatch = varFnRegex.exec(scriptText);
  if (varMatch && varMatch.index !== undefined) {
    const braceIdx = scriptText.indexOf('{', varMatch.index);
    if (braceIdx !== -1) {
      const desc = parseParamDescriptor(varMatch[1] ?? '');
      return {
        label: `addEventListener('message', ${fnName})`,
        ...desc,
        body: extractBalancedBlock(scriptText, braceIdx),
      };
    }
  }

  return null;
}

function extractMessageHandlers(scriptText: string): ExtractedHandler[] {
  const handlers: ExtractedHandler[] = [];

  // 1. addEventListener('message', ...) or .on('message', ...)
  const listenerRegex =
    /(?:addEventListener|\.on)\s*\(\s*(['"])message\1\s*,\s*(?:async\s*)?(?:function\s*(?:[a-zA-Z_$][\w$]*)?\s*\(([^)]*)\)|(\([^)]*\)|[a-zA-Z_$][\w$]*)\s*=>|([a-zA-Z_$][\w$]*))/g;

  let match: RegExpExecArray | null;
  while ((match = listenerRegex.exec(scriptText)) !== null) {
    const namedRef = match[4];
    if (namedRef) {
      const resolved = findNamedFunctionBody(scriptText, namedRef);
      if (resolved) handlers.push(resolved);
      continue;
    }

    const rawParam = match[2] ?? match[3] ?? '';
    const desc = parseParamDescriptor(rawParam);
    const afterMatchIdx = match.index + match[0].length;
    const braceIdx = scriptText.indexOf('{', afterMatchIdx);
    if (braceIdx !== -1 && braceIdx - afterMatchIdx < 20) {
      handlers.push({
        label: "addEventListener('message')",
        ...desc,
        body: extractBalancedBlock(scriptText, braceIdx),
      });
    } else {
      const semiIdx = scriptText.indexOf(';', afterMatchIdx);
      const endIdx =
        semiIdx !== -1
          ? semiIdx
          : Math.min(scriptText.length, afterMatchIdx + 240);
      handlers.push({
        label: "addEventListener('message')",
        ...desc,
        body: scriptText.slice(afterMatchIdx, endIdx),
      });
    }
  }

  // 2. onmessage = function(e) { ... } or onmessage = (e) => { ... }
  const onmessageRegex =
    /\bonmessage\s*=\s*(?:async\s*)?(?:function\s*(?:[a-zA-Z_$][\w$]*)?\s*\(([^)]*)\)|(\([^)]*\)|[a-zA-Z_$][\w$]*)\s*=>)/g;
  while ((match = onmessageRegex.exec(scriptText)) !== null) {
    const rawParam = match[1] ?? match[2] ?? '';
    const desc = parseParamDescriptor(rawParam);
    const afterMatchIdx = match.index + match[0].length;
    const braceIdx = scriptText.indexOf('{', afterMatchIdx);
    if (braceIdx !== -1 && braceIdx - afterMatchIdx < 20) {
      handlers.push({
        label: 'window.onmessage',
        ...desc,
        body: extractBalancedBlock(scriptText, braceIdx),
      });
    }
  }

  return handlers;
}

function analyzeOriginValidation(
  body: string,
  paramName: string | null,
  destructuredOrigin: boolean,
): OriginValidationKind {
  const originPattern = paramName
    ? `(?:\\b${paramName}\\s*\\.\\s*origin\\b|\\b(?:event|msg|message)\\s*\\.\\s*origin\\b)`
    : destructuredOrigin
      ? '\\borigin\\b'
      : '\\b(?:event|e|msg|message)\\s*\\.\\s*origin\\b';

  const hasOriginRef = new RegExp(originPattern).test(body);
  if (!hasOriginRef) return 'none';

  // Weak substring/regex origin checks
  const weakRegex = new RegExp(
    `${originPattern}\\s*\\.\\s*(?:indexOf|includes|startsWith|endsWith|search|match)\\s*\\(`,
  );
  if (weakRegex.test(body)) {
    return 'weak';
  }

  // Strict equality or allowlist membership checks
  const strictEquality = new RegExp(
    `${originPattern}\\s*(?:===|!==|==|!=)\\s*['"\`]|['"\`]\\s*(?:===|!==|==|!=)\\s*${originPattern}|\\.(?:includes|has)\\s*\\(\\s*${originPattern}\\s*\\)`,
  );
  if (strictEquality.test(body)) {
    return 'strict';
  }

  // Origin is referenced in an unrecognized conditional; treat conservatively as weak
  return 'weak';
}

export function analyzePostMessageScript(
  scriptText: string,
): PostMessageMatch[] {
  if (!scriptText) {
    return [];
  }

  const results: PostMessageMatch[] = [];

  if (/(?:addEventListener|\.on|onmessage)\b/.test(scriptText)) {
    const handlers = extractMessageHandlers(scriptText);

  for (const handler of handlers) {
    const dataRefPattern = handler.paramName
      ? `(?:\\b${handler.paramName}\\s*\\.\\s*data\\b|\\b(?:event|message)\\s*\\.\\s*data\\b)`
      : handler.destructuredData
        ? '\\bdata\\b'
        : '\\b(?:event|e|msg|message)\\s*\\.\\s*data\\b';

    const dataRefRegex = new RegExp(dataRefPattern);
    if (!dataRefRegex.test(handler.body)) {
      continue;
    }

    // Collect intermediate variables derived from message data
    const taintedVars = new Set<string>();
    const assignRegex = new RegExp(
      `(?:const|let|var)?\\s*([a-zA-Z_$][\\w$]*)\\s*=\\s*[^;\\n]*${dataRefPattern}[^;\\n]*`,
      'g',
    );
    let assignMatch: RegExpExecArray | null;
    while ((assignMatch = assignRegex.exec(handler.body)) !== null) {
      if (assignMatch[1]) {
        taintedVars.add(assignMatch[1]);
      }
    }

    // Find unsafe DOM sinks and classify data flow
    const detectedSinks = new Set<string>();
    let bestFlow: DataFlowKind | null = null;

    for (const sink of SINK_PATTERNS) {
      sink.regex.lastIndex = 0;
      let sinkMatch: RegExpExecArray | null;
      while ((sinkMatch = sink.regex.exec(handler.body)) !== null) {
        detectedSinks.add(sink.name);
        const expr = sinkMatch[1] ?? '';

        if (dataRefRegex.test(expr)) {
          bestFlow = 'direct';
        } else if (bestFlow !== 'direct') {
          let matchedVar = false;
          for (const varName of taintedVars) {
            if (new RegExp(`\\b${varName}\\b`).test(expr)) {
              matchedVar = true;
              break;
            }
          }
          if (matchedVar) {
            bestFlow = 'indirect';
          } else if (bestFlow === null) {
            bestFlow = 'colocated';
          }
        }
      }
    }

    // Correlate: only flag when message data AND an unsafe sink appear together
    if (detectedSinks.size === 0 || bestFlow === null) {
      continue;
    }

    const originValidation = analyzeOriginValidation(
      handler.body,
      handler.paramName,
      handler.destructuredOrigin,
    );
    const sinkList = Array.from(detectedSinks);

    let severity: Severity;
    let confidence: ConfidenceLevel;
    let status: MitigationStatus;
    let originNote: string;

    if (originValidation === 'strict') {
      severity = bestFlow === 'direct' ? 'MEDIUM' : 'LOW';
      confidence = 'LOW';
      status = 'NEEDS ATTENTION';
      originNote =
        'A strict origin allowlist/equality check appears present in the handler, reducing likelihood, though unsafe DOM sink usage still warrants review.';
    } else if (originValidation === 'weak') {
      severity = 'HIGH';
      confidence = bestFlow === 'direct' ? 'HIGH' : 'MEDIUM';
      status = 'ACTIVE';
      originNote =
        'Origin validation uses a substring/pattern check (e.g. indexOf/includes/startsWith) that may be bypassable.';
    } else {
      severity = bestFlow === 'direct' ? 'CRITICAL' : 'HIGH';
      confidence =
        bestFlow === 'direct'
          ? 'HIGH'
          : bestFlow === 'indirect'
            ? 'MEDIUM'
            : 'LOW';
      status = bestFlow === 'colocated' ? 'NEEDS ATTENTION' : 'ACTIVE';
      originNote =
        'No visible event.origin validation was found in this handler snippet (this does not prove validation is absent elsewhere).';
    }

    const flowNote =
      bestFlow === 'direct'
        ? 'Message data appears to flow directly into'
        : bestFlow === 'indirect'
          ? 'Message data appears to flow via an intermediate variable into'
          : 'Message data and';

      results.push({
        listenerLabel: handler.label,
        sinks: sinkList,
        dataFlow: bestFlow,
        originValidation,
        severity,
        confidence,
        status,
        snippet: truncateValue(handler.body, 160),
        explanation: `${flowNote} ${sinkList.join(', ')} inside ${handler.label}. ${originNote} Static heuristic only; does not prove runtime exploitability.`,
      });
    }
  }

  // Outbound postMessage() carrying executable HTML/event-handler markup or wildcard '*'
  if (scriptText.includes('postMessage')) {
    const postMsgRegex = /\.postMessage\s*\(([\s\S]{1,300}?)\)/g;
    let pmMatch: RegExpExecArray | null;
    while ((pmMatch = postMsgRegex.exec(scriptText)) !== null) {
      const args = pmMatch[1] ?? '';
      const hasHtmlPayload =
        /<(?:script|img|svg|iframe|body|a|div|video|audio)\b/i.test(args) ||
        /\bon[a-z]+\s*=/i.test(args) ||
        /\bjavascript:/i.test(args);
      const hasWildcardTarget = /,\s*(['"])\*\1\s*$/.test(args);

      if (hasHtmlPayload) {
        results.push({
          listenerLabel: 'postMessage() dispatch',
          sinks: ['postMessage'],
          dataFlow: 'direct',
          originValidation: hasWildcardTarget ? 'none' : 'weak',
          severity: hasWildcardTarget ? 'CRITICAL' : 'HIGH',
          confidence: 'HIGH',
          status: 'ACTIVE',
          snippet: truncateValue(pmMatch[0], 160),
          explanation: `Outbound postMessage() dispatches HTML/event-handler markup${hasWildcardTarget ? ' with wildcard "*" targetOrigin' : ''}. Static heuristic only; does not prove runtime exploitability.`,
        });
      }
    }
  }

  return results;
}

export const postMessageRule: DetectionRule = {
  id: 'postmessage-dom-xss',
  category: 'POSTMESSAGE_DOM_XSS',
  evaluateElement(element: Element, ctx: DetectionRuleContext): Finding[] {
    if (element.tagName.toLowerCase() !== 'script') return [];
    if (element.hasAttribute('src')) return [];

    const scriptText = element.textContent ?? '';
    const matches = analyzePostMessageScript(scriptText);

    return matches.map((m) => ({
      id: createFindingId(
        'POSTMESSAGE_DOM_XSS',
        element,
        m.listenerLabel,
        `${m.sinks.join(',')}|${m.snippet}`,
      ),
      category: 'POSTMESSAGE_DOM_XSS',
      threatType: `postMessage -> ${m.sinks.join('/')}`,
      elementName: 'script',
      attributeName: m.listenerLabel,
      detectedValue: m.snippet,
      severity: m.severity,
      confidence: m.confidence,
      timestamp: ctx.timestamp,
      pageUrl: ctx.pageUrl,
      explanation: m.explanation,
      status: m.status,
      source: ctx.source,
      mitigable: false,
    }));
  },
};
