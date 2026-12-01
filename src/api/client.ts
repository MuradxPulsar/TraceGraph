import { MockClient } from "@/api/mockClient";
import type {
  AppSettings,
  ArtifactDetection,
  AttackReplayStep,
  Case,
  Evidence,
  Finding,
  GraphData,
  LogIntegrityData,
  ReportData,
  Rule,
  TimelineEvent,
} from "@/types/forensics";

export interface CreateCaseInput {
  name: string;
  hostName: string;
  osVersion?: string;
  examiner: string;
  summary?: string;
}

export interface AddEvidenceInput {
  filename: string;
  sizeBytes: number;
  sha256: string;
  imageType: Evidence["imageType"];
  detectedArtifacts: ArtifactDetection[];
}

export interface TraceGraphClient {
  listCases(): Promise<Case[]>;
  createCase(input: CreateCaseInput): Promise<Case>;
  listEvidence(caseId: string): Promise<Evidence[]>;
  addEvidence(caseId: string, input: AddEvidenceInput): Promise<Evidence>;
  getTimeline(caseId: string): Promise<TimelineEvent[]>;
  getGraph(caseId: string): Promise<GraphData>;
  getFindings(caseId: string): Promise<Finding[]>;
  getLogIntegrity(caseId: string): Promise<LogIntegrityData>;
  getAttackReplay(caseId: string): Promise<AttackReplayStep[]>;
  getRules(): Promise<Rule[]>;
  toggleRule(ruleId: string, enabled: boolean): Promise<Rule>;
  updateRuleCode(ruleId: string, code: string): Promise<Rule>;
  getReport(caseId: string): Promise<ReportData>;
  getSettings(): Promise<AppSettings>;
  updateSettings(patch: Partial<AppSettings>): Promise<AppSettings>;
  resetDemo(): Promise<Case[]>;
}

/**
 * Active API client singleton. Replace MockClient with a Tauri IPC / HTTP client
 * in future phases with zero UI changes.
 */
export const apiClient: TraceGraphClient = new MockClient();
