import { EngineUnavailableError, HttpClient, type EngineConnectionConfig } from "@/api/httpClient";
import { MockClient } from "@/api/mockClient";
import type {
  AppSettings,
  ArtifactDetection,
  AttackReplayStep,
  Case,
  CustodyEntry,
  DataMode,
  Evidence,
  Finding,
  GraphData,
  IngestProgressEvent,
  LocalSystemDisk,
  LogIntegrityData,
  ReportData,
  ReportExportFormat,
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
  updateRuleParams(
    ruleId: string,
    params: Record<string, number | string | boolean>,
  ): Promise<Rule>;
  reanalyzeCase(caseId: string): Promise<Record<string, number>>;
  getReport(caseId: string): Promise<ReportData>;
  exportReport(caseId: string, format: ReportExportFormat): Promise<Blob>;
  getSettings(): Promise<AppSettings>;
  updateSettings(patch: Partial<AppSettings>): Promise<AppSettings>;
  resetDemo(): Promise<Case[]>;
  checkHealth(): Promise<{ status: string; version?: string }>;
  listSystemDisks(): Promise<LocalSystemDisk[]>;
  startIngestJob(caseId: string, imagePath: string, examiner?: string): Promise<{ jobId: string }>;
  subscribeIngestJob(
    jobId: string,
    onProgress: (event: IngestProgressEvent) => void,
    signal?: AbortSignal,
  ): Promise<IngestProgressEvent>;
  cancelIngestJob(jobId: string): Promise<{ cancelled: boolean }>;
  getCustodyLog(caseId: string): Promise<CustodyEntry[]>;
}

async function resolveTauriEngineConfig(): Promise<EngineConnectionConfig> {
  const win = globalThis as unknown as {
    __TAURI_INTERNALS__?: unknown;
  };
  if (win.__TAURI_INTERNALS__) {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke<EngineConnectionConfig>("get_engine_config");
  }
  const baseUrl = import.meta.env.VITE_ENGINE_URL as string | undefined;
  if (!baseUrl) {
    throw new EngineUnavailableError(
      "Local forensic engine is offline. Launch TraceGraph via the desktop application or start the Dissect sidecar service.",
    );
  }
  const token = (import.meta.env.VITE_ENGINE_TOKEN as string | undefined) ?? "";
  return { baseUrl, token };
}

async function restartTauriEngine(): Promise<EngineConnectionConfig | null> {
  const win = globalThis as unknown as {
    __TAURI_INTERNALS__?: unknown;
  };
  if (!win.__TAURI_INTERNALS__) return null;
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<EngineConnectionConfig>("restart_engine");
}

const mockClientInstance = new MockClient();
let httpClientInstance = new HttpClient({
  resolveConfig: resolveTauriEngineConfig,
  restartEngine: restartTauriEngine,
});
let currentMode: DataMode = import.meta.env.MODE === "test" ? "demo" : "real";

export function getApiMode(): DataMode {
  return currentMode;
}

export function setApiMode(mode: DataMode, customConfig?: EngineConnectionConfig): void {
  currentMode = mode;
  if (customConfig) {
    httpClientInstance = new HttpClient({
      resolveConfig: () => Promise.resolve(customConfig),
      restartEngine: restartTauriEngine,
    });
  } else if (mode === "real") {
    httpClientInstance = new HttpClient({
      resolveConfig: resolveTauriEngineConfig,
      restartEngine: restartTauriEngine,
    });
  }
}

function activeClient(): TraceGraphClient {
  return currentMode === "real" ? httpClientInstance : mockClientInstance;
}

/**
 * Active API client proxy. UI components and stores consume this boundary exclusively
 * regardless of Demo (MockClient) or Real (HttpClient + Dissect FastAPI sidecar) mode.
 */
export const apiClient: TraceGraphClient = {
  listCases: () => activeClient().listCases(),
  createCase: (input) => activeClient().createCase(input),
  listEvidence: (caseId) => activeClient().listEvidence(caseId),
  addEvidence: (caseId, input) => activeClient().addEvidence(caseId, input),
  getTimeline: (caseId) => activeClient().getTimeline(caseId),
  getGraph: (caseId) => activeClient().getGraph(caseId),
  getFindings: (caseId) => activeClient().getFindings(caseId),
  getLogIntegrity: (caseId) => activeClient().getLogIntegrity(caseId),
  getAttackReplay: (caseId) => activeClient().getAttackReplay(caseId),
  getRules: () => activeClient().getRules(),
  toggleRule: (ruleId, enabled) => activeClient().toggleRule(ruleId, enabled),
  updateRuleCode: (ruleId, code) => activeClient().updateRuleCode(ruleId, code),
  updateRuleParams: (ruleId, params) => activeClient().updateRuleParams(ruleId, params),
  reanalyzeCase: (caseId) => activeClient().reanalyzeCase(caseId),
  getReport: (caseId) => activeClient().getReport(caseId),
  exportReport: (caseId, format) => activeClient().exportReport(caseId, format),
  getSettings: () => activeClient().getSettings(),
  updateSettings: (patch) => activeClient().updateSettings(patch),
  resetDemo: () => activeClient().resetDemo(),
  checkHealth: () => activeClient().checkHealth(),
  listSystemDisks: () => activeClient().listSystemDisks(),
  startIngestJob: (caseId, imagePath, examiner) =>
    activeClient().startIngestJob(caseId, imagePath, examiner),
  subscribeIngestJob: (jobId, onProgress, signal) =>
    activeClient().subscribeIngestJob(jobId, onProgress, signal),
  cancelIngestJob: (jobId) => activeClient().cancelIngestJob(jobId),
  getCustodyLog: (caseId) => activeClient().getCustodyLog(caseId),
};
