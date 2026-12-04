export type ScreenId =
  | "cases"
  | "evidence"
  | "timeline"
  | "graph"
  | "log-integrity"
  | "findings"
  | "replay"
  | "rules"
  | "report"
  | "settings";

export type ArtifactSource =
  | "MFT"
  | "$UsnJrnl"
  | "Prefetch"
  | "Amcache"
  | "ShimCache"
  | "SRUM"
  | "EVTX"
  | "BAM"
  | "LNK"
  | "JumpLists"
  | "Persistence"
  | "Correlated";

export type ReportExportFormat = "html" | "pdf" | "json" | "csv";

export type EvidenceKind = "fact" | "inference";
export type ConfidenceLevel = "high" | "medium" | "low";
export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export interface TimeWindow {
  /** UTC ISO-8601 timestamp */
  start: string;
  /** UTC ISO-8601 timestamp */
  end: string;
}

export interface ArtifactDetection {
  artifact: Exclude<ArtifactSource, "Correlated">;
  status: "found" | "missing" | "tampered";
  recordCount: number;
  sha256?: string;
  note: string;
  /** Honesty Rule: ShimCache and Amcache are presence evidence, not proof of execution */
  presenceOnly?: boolean;
}

export interface Evidence {
  id: string;
  caseId: string;
  filename: string;
  sizeBytes: number;
  sha256: string;
  acquiredAt: string;
  imageType: "E01" | "VHDX" | "RAW" | "Collection";
  detectedArtifacts: ArtifactDetection[];
}

export interface Case {
  id: string;
  name: string;
  hostName: string;
  osVersion: string;
  examiner: string;
  createdAt: string;
  updatedAt: string;
  evidenceHash: string;
  integrityStatus: "tampering-detected" | "anomalies-found" | "verified";
  summary: string;
  isDemo: boolean;
  stats: {
    totalEvents: number;
    ghostNodes: number;
    findingsCritical: number;
    logGaps: number;
  };
}

export interface TimelineEvent {
  id: string;
  caseId: string;
  /** UTC ISO-8601 timestamp */
  timestamp: string;
  lane: ArtifactSource;
  sources: ArtifactSource[];
  kind: EvidenceKind;
  confidence: ConfidenceLevel;
  timeWindow: TimeWindow;
  mitreId?: string;
  title: string;
  summary: string;
  processName?: string;
  filePath?: string;
  isTamper: boolean;
  isBenign: boolean;
  /** SRUM data is always reported in an hourly window, never an exact second */
  granularity?: "exact" | "hourly";
  srumBytesOutbound?: number;
  eventRecordId?: number;
  eventId?: number;
  details: Record<string, string | number | boolean>;
}

export interface GraphNode {
  id: string;
  label: string;
  nodeType:
    "host" | "process" | "file" | "log-channel" | "network" | "ghost-process" | "ghost-file";
  sources: ArtifactSource[];
  kind: EvidenceKind;
  confidence: ConfidenceLevel;
  timeWindow: TimeWindow;
  mitreId?: string;
  summary: string;
  why?: string;
  knownFalsePositives?: string;
  isTamper?: boolean;
  metadata: Record<string, string | number | boolean>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  why?: string;
  kind: EvidenceKind;
  confidence: ConfidenceLevel;
  sources: ArtifactSource[];
  timeWindow: TimeWindow;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Finding {
  id: string;
  caseId: string;
  title: string;
  description: string;
  why?: string;
  knownFalsePositives?: string;
  detectorId?: string;
  severity: SeverityLevel;
  sources: ArtifactSource[];
  kind: EvidenceKind;
  confidence: ConfidenceLevel;
  timeWindow: TimeWindow;
  mitreId?: string;
  mitreTactic?: string;
  affectedAsset: string;
  relatedNodeIds: string[];
  relatedEventIds: string[];
  recommendation: string;
}

export interface LogGap {
  id: string;
  channel: "Security" | "System" | "Application" | "PowerShell/Operational";
  startRecordId: number;
  endRecordId: number;
  missingCount: number;
  clearEventId?: 1102 | 104;
  clearedByUser?: string;
  timeWindow: TimeWindow;
  severity: "critical" | "high" | "medium";
  note: string;
}

export interface LogChannelHeatmapBucket {
  bucketIndex: number;
  startRecordId: number;
  endRecordId: number;
  status: "present" | "gap" | "cleared";
  missingCount: number;
}

export interface LogChannelSummary {
  channel: "Security" | "System" | "Application" | "PowerShell/Operational";
  totalExpectedRecords: number;
  observedRecords: number;
  missingRecords: number;
  integrityStatus: "tampered" | "intact";
  buckets: LogChannelHeatmapBucket[];
}

export interface LogIntegrityData {
  caseId: string;
  usnResetDetected: boolean;
  usnFirstRecordAt: string;
  usnExpectedEarliestAt: string;
  channels: LogChannelSummary[];
  gaps: LogGap[];
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: SeverityLevel;
  mitreId?: string;
  sources: ArtifactSource[];
  language: "yaml" | "sigma-like";
  code: string;
  params?: Record<string, number | string | boolean>;
  isRealDetector?: boolean;
  lastModifiedAt: string;
}

export interface AttackReplayStep {
  stepNumber: number;
  timestamp: string;
  title: string;
  narrative: string;
  kind: EvidenceKind;
  confidence: ConfidenceLevel;
  sources: ArtifactSource[];
  mitreId?: string;
  activeNodeIds: string[];
  activeEdgeIds: string[];
  isTamperStep: boolean;
}

export interface ReportData {
  caseId: string;
  caseName?: string;
  hostName?: string;
  osVersion?: string;
  examiner?: string;
  generatedAt: string;
  executiveSummary: string;
  readOnlyVerified?: boolean;
  antiForensicsSummary: string[];
  keyFindingsCount: number;
  ghostNodesCount: number;
  ghostNodes?: Array<{
    id: string;
    label: string;
    mitreId?: string;
    confidence: ConfidenceLevel;
    windowStart: string;
    windowEnd: string;
    sources: ArtifactSource[];
    summary: string;
  }>;
  mitreTechniques: Array<{ id: string; name: string; count: number }>;
  honestyDisclosures: string[];
  citedNarrative?: string[];
  findingsTimeline?: Array<{
    findingId: string;
    evidenceId: string;
    title: string;
    kind: EvidenceKind;
    severity: SeverityLevel;
    confidence: ConfidenceLevel;
    mitreId?: string;
    sources: ArtifactSource[];
    windowStart: string;
    windowEnd: string;
    why: string;
    knownFalsePositives?: string;
  }>;
  limitations?: string[];
  custodyRows?: CustodyEntry[];
  evidenceHashes?: Array<{
    evidenceId: string;
    filename: string;
    imageType: string;
    sizeBytes: number;
    sha256: string;
    acquiredAt: string;
  }>;
}

export interface AppSettings {
  reduceMotionOverride: boolean;
  timelineDensity: "compact" | "comfortable";
  defaultConfidenceFilter: ConfidenceLevel | "all";
  showBenignBaseline: boolean;
  autoOpenInspectorOnSelect: boolean;
}

export type DataMode = "demo" | "real";

export interface LocalSystemDisk {
  id: string;
  label: string;
  mountPath: string;
  hostName: string;
  osVersion: string;
  totalBytes: number;
  usedBytes: number;
  freeBytes: number;
  isCurrentSystem: boolean;
}

export interface IngestProgressEvent {
  jobId: string;
  caseId: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  stage: string;
  progress: number;
  message: string;
  evidenceId?: string | null;
  sha256?: string | null;
  counts?: Record<string, number>;
  error?: string | null;
}

export interface CustodyEntry {
  id: number;
  caseId: string | null;
  evidenceId: string | null;
  who: string;
  what: string;
  whenUtc: string;
  sha256: string | null;
  details: Record<string, unknown>;
}

export type InspectorTarget =
  | { type: "node"; item: GraphNode }
  | { type: "event"; item: TimelineEvent }
  | { type: "finding"; item: Finding }
  | { type: "gap"; item: LogGap };
