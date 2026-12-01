export type ThreatSeverity = 'Normal' | 'Medium' | 'High' | 'Critical';

export type SampleDatasetId =
  | 'none'
  | 'baseline'
  | 'ssh_bruteforce'
  | 'sqli_spike'
  | 'custom'
  | 'url';

export interface RawLogEntry {
  id: string;
  timestamp: string;
  sourceIp: string;
  destinationPort: number;
  statusCode: number;
  bytesTransferred: number;
}

export interface AnalyzedLogEvent extends RawLogEntry {
  epochMs: number;
  bytesZScore: number;
  ipVolumeZScore: number;
  ipFailureRate: number;
  ipDistinctPorts: number;
  anomalyScore: number;
  isFlagged: boolean;
  severity: ThreatSeverity;
  mitreId: string;
  classification: string;
  triggers: string[];
}

export interface TimeBucket {
  label: string;
  timestampMs: number;
  totalRequests: number;
  anomalies: number;
  totalBytes: number;
}

export interface SuspiciousIpSummary {
  sourceIp: string;
  totalRequests: number;
  flaggedCount: number;
  failureRatePct: number;
  distinctPorts: number[];
  maxZScore: number;
  maxAnomalyScore: number;
  avgBytes: number;
  primaryVector: string;
  severity: ThreatSeverity;
}

export interface DatasetSummary {
  datasetName: string;
  totalLogs: number;
  anomaliesFlagged: number;
  anomalyRatePct: number;
  topThreatVector: string;
  systemRiskScore: number;
  systemRiskLabel: 'Low' | 'Elevated' | 'High' | 'Critical';
  meanBytes: number;
  stdDevBytes: number;
  meanIpVolume: number;
  stdDevIpVolume: number;
  timeSpanLabel: string;
  events: AnalyzedLogEvent[];
  timeBuckets: TimeBucket[];
  suspiciousIps: SuspiciousIpSummary[];
}

export interface ThreatTriageReport {
  severity: ThreatSeverity;
  mitreId: string;
  classification: string;
  confidencePct: number;
  technicalRootCause: string;
  statisticalEvidence: {
    label: string;
    value: string;
    threshold: string;
    elevated: boolean;
  }[];
  remediationSteps: {
    phase: 'Contain' | 'Eradicate' | 'Harden' | 'Detect';
    title: string;
    action: string;
  }[];
  detectionRuleSnippet: string;
}

export interface GeminiTriageSupplement {
  executiveSummary: string;
  attackerTtpHypothesis: string;
  containmentCommand: string;
  recommendedPlaybookSteps: string[];
}
