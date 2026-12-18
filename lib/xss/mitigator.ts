import type {
  Finding,
  MitigationAction,
  MitigationConfig,
} from './types';

function isCategoryAllowedByConfig(
  finding: Finding,
  config: MitigationConfig,
): boolean {
  if (
    finding.category === 'INLINE_EVENT_HANDLER' ||
    finding.category === 'SVG_PATTERN'
  ) {
    return config.neutralizeEventHandlers;
  }
  if (finding.category === 'DANGEROUS_URL_SCHEME') {
    return config.neutralizeDangerousUrls;
  }
  return false;
}

export function neutralizeFindingOnElement(
  element: Element,
  finding: Finding,
  config: MitigationConfig,
  bypassEnabledCheck = false,
): { updatedFinding: Finding; action: MitigationAction | null } {
  if (!bypassEnabledCheck && !config.enabled) {
    return { updatedFinding: finding, action: null };
  }

  if (!finding.mitigable || !finding.attributeName) {
    return { updatedFinding: finding, action: null };
  }

  if (!bypassEnabledCheck && !isCategoryAllowedByConfig(finding, config)) {
    return { updatedFinding: finding, action: null };
  }

  const attrName = finding.attributeName;
  const previousValue = element.getAttribute(attrName) ?? finding.detectedValue;

  if (!element.hasAttribute(attrName)) {
    const action: MitigationAction = {
      id: `mit_${finding.id}_${Date.now()}`,
      findingId: finding.id,
      elementName: finding.elementName,
      attributeName: attrName,
      previousValue,
      timestamp: Date.now(),
      succeeded: false,
      reason: `Attribute "${attrName}" was no longer present on <${finding.elementName}>.`,
    };
    return { updatedFinding: finding, action };
  }

  try {
    element.removeAttribute(attrName);
  } catch (err) {
    const action: MitigationAction = {
      id: `mit_${finding.id}_${Date.now()}`,
      findingId: finding.id,
      elementName: finding.elementName,
      attributeName: attrName,
      previousValue,
      timestamp: Date.now(),
      succeeded: false,
      reason:
        err instanceof Error
          ? err.message
          : 'Failed to remove attribute from DOM element.',
    };
    return { updatedFinding: finding, action };
  }

  // Verify the DOM modification actually succeeded before marking NEUTRALIZED
  const succeeded = !element.hasAttribute(attrName);
  const action: MitigationAction = {
    id: `mit_${finding.id}_${Date.now()}`,
    findingId: finding.id,
    elementName: finding.elementName,
    attributeName: attrName,
    previousValue,
    timestamp: Date.now(),
    succeeded,
    reason: succeeded
      ? `Removed "${attrName}" attribute from <${finding.elementName}>.`
      : `Attribute "${attrName}" persisted after removal attempt.`,
  };

  const updatedFinding: Finding = succeeded
    ? {
        ...finding,
        status: 'NEUTRALIZED',
        explanation: `${finding.explanation} [Neutralized: removed "${attrName}" attribute.]`,
      }
    : finding;

  return { updatedFinding, action };
}
