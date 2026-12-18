export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type EUStandard =
  | 'GDPR Art. 25/32'
  | 'EU Cyber Resilience Act'
  | 'NIS2'
  | 'PSD2';

export type RuleCategory =
  | 'access-control'
  | 'payment-integrity'
  | 'gdpr-cra-hygiene'
  | 'link-graph'
  | 'package-integrity';

export interface ScannedFile {
  path: string;
  content: string;
  language: 'ts' | 'tsx' | 'js' | 'jsx' | 'html' | 'css' | 'json' | 'env' | 'sql' | 'other';
}

export interface AuditFinding {
  id: string;
  ruleId: string;
  unitName: string;
  title: string;
  severity: Severity;
  owaspAsvs: string;
  euStandard: EUStandard;
  category: RuleCategory;
  filePath: string;
  line: number;
  column?: number;
  snippet: string;
  exploitScenario: string;
  fixCode: string;
  remediationSummary: string;
}

export interface AuditRule {
  id: string;
  unitName: string;
  name: string;
  description: string;
  category: RuleCategory;
  severity: Severity;
  owaspAsvs: string;
  euStandard: EUStandard;
  supportedExtensions?: string[];
  scan: (file: ScannedFile, allFiles: ScannedFile[]) => AuditFinding[];
}

export interface LinkGraphSummary {
  totalLinksChecked: number;
  brokenInternalLinks: number;
  mixedContentLinks: number;
  insecureExternalLinks: number;
}

export interface PackageAuditSummary {
  packagesChecked: number;
  suspiciousPackages: number;
  typosquattedPackages: number;
  unpinnedVersions: number;
}

export interface ComplianceBreakdown {
  euStandard: EUStandard;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export type LiveCorsStatus =
  | 'accessible'
  | 'partial-cors'
  | 'cors-blocked'
  | 'network-error';

export type LiveFetchStrategy =
  | 'direct'
  | 'github-raw'
  | 'local-proxy'
  | 'public-cors-relay';

export interface LiveSiteContext {
  pageTitle: string | null;
  metaDescription: string | null;
  language: string | null;
  protocol: 'HTTPS' | 'HTTP';
  httpStatus: number | null;
  htmlBytes: number;
  detectedStack: string[];
  trackingSignals: string[];
  inlineScriptCount: number;
  externalScriptCount: number;
  stylesheetCount: number;
  formCount: number;
  insecureFormCount: number;
  iframeCount: number;
  internalLinkCount: number;
  externalLinkCount: number;
  thirdPartyDomains: string[];
  hasMetaCsp: boolean;
  hasViewport: boolean;
  hasCanonical: boolean;
  contextSummary: string;
}

export interface LiveHeaderInspection {
  name: string;
  value: string | null;
  status: 'present' | 'missing-or-cors-hidden' | 'cors-hidden';
}

export interface LiveBrokenLinkDetail {
  url: string;
  status: number;
  filePath: string;
  line: number;
  snippet: string;
}

export interface LiveAuditMetadata {
  targetUrl: string;
  finalUrl: string;
  corsStatus: LiveCorsStatus;
  corsBlocked: boolean;
  summaryMessage: string;
  accessibleHeaders: LiveHeaderInspection[];
  corsRestrictedHeaders: string[];
  blockedAssets: string[];
  probedLinks: number;
  probedBrokenLinks: number;
  corsBlockedLinks: number;
  probedBrokenLinkDetails?: LiveBrokenLinkDetail[];
  fetchStrategy?: LiveFetchStrategy;
  relayHost?: string;
  siteContext?: LiveSiteContext;
}

export interface AuditReport {
  timestamp: string;
  sourceLabel: string;
  filesScanned: number;
  totalLinesScanned: number;
  score: number; // 0-100
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: AuditFinding[];
  severityCounts: Record<Severity, number>;
  complianceBreakdown: ComplianceBreakdown[];
  linkGraph: LinkGraphSummary;
  packageAudit: PackageAuditSummary;
  durationMs: number;
  liveAudit?: LiveAuditMetadata;
}
