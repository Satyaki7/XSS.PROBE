const SUSPICIOUS_JS_PATTERN =
  /\b(?:alert|confirm|prompt|print|eval|Function|setTimeout|setInterval|execScript)\s*\(|\bdocument\s*\.\s*(?:cookie|write|writeln|domain|location)\b|\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.body)\b|\b(?:navigator\.sendBeacon|fetch|XMLHttpRequest|window\.open|String\.fromCharCode|atob)\s*\(/i;

export function truncateValue(value: string, maxLength = 160): string {
  const cleaned = value.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLength) return cleaned;
  return `${cleaned.slice(0, maxLength - 3)}...`;
}

export function hasSuspiciousJsSignature(value: string): boolean {
  return SUSPICIOUS_JS_PATTERN.test(value);
}

/**
 * Normalizes a URL attribute value before protocol inspection so obfuscated
 * schemes like "java\nscript:" or "  JaVaScRiPt:" are detected accurately.
 */
export function extractNormalizedProtocol(rawValue: string): string | null {
  if (!rawValue) return null;

  // Strip ASCII control characters and whitespace that HTML/URL parsers ignore in schemes
  let stripped = rawValue.replace(/[\u0000-\u0020\u007f]+/g, '');

  // Attempt safe percent-decoding of the leading scheme portion only
  const colonIdx = stripped.indexOf(':');
  if (colonIdx === -1) return null;

  const rawScheme = stripped.slice(0, colonIdx);
  let decodedScheme = rawScheme;
  try {
    decodedScheme = decodeURIComponent(rawScheme).replace(
      /[\u0000-\u0020\u007f]+/g,
      '',
    );
  } catch {
    // Keep stripped scheme if malformed percent-encoding is present
  }

  const normalized = decodedScheme.toLowerCase();
  if (!/^[a-z][a-z0-9+.-]*$/.test(normalized)) {
    return null;
  }
  return normalized;
}

export function getElementDomPath(element: Element): string {
  const parts: string[] = [];
  let current: Element | null = element;
  let depth = 0;

  while (current && depth < 6) {
    const tag = current.tagName.toLowerCase();
    if (current.id) {
      parts.unshift(`${tag}#${current.id}`);
      break;
    }

    let index = 1;
    let sibling = current.previousElementSibling;
    while (sibling) {
      if (sibling.tagName === current.tagName) {
        index += 1;
      }
      sibling = sibling.previousElementSibling;
    }

    parts.unshift(`${tag}:nth-of-type(${index})`);
    current = current.parentElement;
    depth += 1;
  }

  return parts.join('>');
}

export function hashString(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

export function createFindingId(
  category: string,
  element: Element,
  attributeName: string | undefined,
  detectedValue: string,
): string {
  const path = getElementDomPath(element);
  const key = `${category}|${path}|${attributeName ?? ''}|${detectedValue.slice(0, 120)}`;
  return `xss_${hashString(key)}`;
}
