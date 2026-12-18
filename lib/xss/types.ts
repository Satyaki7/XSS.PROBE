export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type MitigationStatus =
  | 'ACTIVE'
  | 'NEEDS ATTENTION'
  | 'NEUTRALIZED'
  | 'BLOCKED';

export type ConfidenceLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export type DetectionCategory =
  | 'INLINE_EVENT_HANDLER'
  | 'DANGEROUS_URL_SCHEME'
  | 'SVG_PATTERN'
  | 'EMBEDDED_HTML_IFRAME'
  | 'SUSPICIOUS_DOM_PATTERN'
  | 'POSTMESSAGE_DOM_XSS'
  | 'PREVENTIVE_DOM_BLOCK';

export interface Finding {
  id: string;
  category: DetectionCategory;
  threatType: string;
  elementName: string;
  attributeName?: string;
  detectedValue: string;
  severity: Severity;
  confidence?: ConfidenceLevel;
  timestamp: number;
  pageUrl: string;
  explanation: string;
  status: MitigationStatus;
  source: 'initial' | 'mutation' | 'preventive';
  mitigable: boolean;
}

export interface MitigationConfig {
  enabled: boolean;
  neutralizeEventHandlers: boolean;
  neutralizeDangerousUrls: boolean;
  maxRemovalsPerPass: number;
}

export const DEFAULT_MITIGATION_CONFIG: MitigationConfig = {
  enabled: false,
  neutralizeEventHandlers: true,
  neutralizeDangerousUrls: true,
  maxRemovalsPerPass: 25,
};

export interface MitigationAction {
  id: string;
  findingId: string;
  elementName: string;
  attributeName: string;
  previousValue: string;
  timestamp: number;
  succeeded: boolean;
  reason?: string;
}

export interface ScanProgressPayload {
  tabId?: number;
  step: number;
  totalSteps: number;
  percent: number;
  label: string;
}

export interface ScanResult {
  tabId: number;
  pageUrl: string;
  hostname: string;
  findings: Finding[];
  mitigationHistory: MitigationAction[];
  scannedElements: number;
  scannedAt: number;
  monitoringActive: boolean;
}

export interface DetectionRuleContext {
  pageUrl: string;
  timestamp: number;
  source: 'initial' | 'mutation';
}

export interface DetectionRule {
  id: string;
  category: DetectionCategory;
  evaluateElement: (
    element: Element,
    ctx: DetectionRuleContext,
  ) => Finding[];
}

export type ExtensionMessage =
  | {
    type: 'SCAN_TAB_REQUEST';
    tabId?: number;
    mitigationConfig?: MitigationConfig;
  }
  | {
    type: 'SCAN_PROGRESS';
    payload: ScanProgressPayload;
  }
  | {
    type: 'SCAN_COMPLETE';
    payload: ScanResult;
  }
  | {
    type: 'MUTATION_FINDINGS';
    payload: {
      pageUrl: string;
      findings: Finding[];
      mitigationHistory: MitigationAction[];
    };
  }
  | {
    type: 'PREVENTIVE_FINDINGS';
    payload: {
      pageUrl: string;
      findings: Finding[];
    };
  }
  | {
    type: 'GET_TAB_STATE';
    tabId: number;
  }
  | {
    type: 'MITIGATE_FINDING';
    tabId: number;
    findingId: string;
  }
  | {
    type: 'UPDATE_MITIGATION_CONFIG';
    tabId?: number;
    config: MitigationConfig;
  }
  | {
    type: 'PING_CONTENT_SCRIPT';
  };
