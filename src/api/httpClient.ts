import type { AddEvidenceInput, CreateCaseInput, TraceGraphClient } from "@/api/client";
import type {
  AppSettings,
  AttackReplayStep,
  Case,
  CustodyEntry,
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

export interface EngineConnectionConfig {
  baseUrl: string;
  token: string;
}

export class EngineUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EngineUnavailableError";
  }
}

export type EngineConfigResolver = () => Promise<EngineConnectionConfig>;
export type EngineRestarter = () => Promise<EngineConnectionConfig | null>;

export class HttpClient implements TraceGraphClient {
  private config: EngineConnectionConfig | null = null;
  private readonly resolveConfig: EngineConfigResolver;
  private readonly restartEngine?: EngineRestarter;
  private readonly fetchImpl: typeof fetch;

  constructor(options: {
    resolveConfig: EngineConfigResolver;
    restartEngine?: EngineRestarter;
    fetchImpl?: typeof fetch;
  }) {
    this.resolveConfig = options.resolveConfig;
    this.restartEngine = options.restartEngine;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async getConfig(): Promise<EngineConnectionConfig> {
    if (!this.config) {
      this.config = await this.resolveConfig();
    }
    return this.config;
  }

  private async request<T>(path: string, init?: RequestInit, allowRestart = true): Promise<T> {
    const cfg = await this.getConfig();
    const url = `${cfg.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${cfg.token}`,
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
    };

    try {
      const resp = await this.fetchImpl(url, {
        ...init,
        headers: {
          ...headers,
          ...(init?.headers as Record<string, string> | undefined),
        },
      });
      if (!resp.ok) {
        const text = await resp.text().catch(() => resp.statusText);
        throw new Error(`Engine HTTP ${resp.status}: ${text}`);
      }
      return (await resp.json()) as T;
    } catch (err) {
      // Network/connection failure -> attempt auto-restart once if Tauri sidecar restarter exists
      const isNetworkErr =
        err instanceof TypeError ||
        (err instanceof Error && /fetch|network|refused|failed/i.test(err.message));

      if (isNetworkErr && allowRestart && this.restartEngine) {
        const restarted = await this.restartEngine().catch(() => null);
        if (restarted) {
          this.config = restarted;
          return this.request<T>(path, init, false);
        }
      }
      if (isNetworkErr) {
        throw new EngineUnavailableError(
          "Local forensic engine is unreachable. Verify the TraceGraph sidecar is running or switch to Demo data in Settings.",
        );
      }
      throw err;
    }
  }

  async checkHealth(): Promise<{ status: string; version?: string }> {
    const cfg = await this.getConfig();
    const resp = await this.fetchImpl(`${cfg.baseUrl}/api/health`);
    if (!resp.ok) {
      throw new EngineUnavailableError(`Engine health check failed (${resp.status})`);
    }
    return (await resp.json()) as { status: string; version?: string };
  }

  async listCases(): Promise<Case[]> {
    return this.request<Case[]>("/api/cases");
  }

  async createCase(input: CreateCaseInput): Promise<Case> {
    return this.request<Case>("/api/cases", {
      method: "POST",
      body: JSON.stringify(input),
    });
  }

  async listEvidence(caseId: string): Promise<Evidence[]> {
    return this.request<Evidence[]>(`/api/cases/${encodeURIComponent(caseId)}/evidence`);
  }

  async addEvidence(caseId: string, _input: AddEvidenceInput): Promise<Evidence> {
    const existing = await this.listEvidence(caseId);
    const first = existing[0];
    if (!first) {
      throw new Error("Real engine adds evidence via startIngestJob(caseId, imagePath).");
    }
    return first;
  }

  async startIngestJob(
    caseId: string,
    imagePath: string,
    examiner?: string,
  ): Promise<{ jobId: string }> {
    return this.request<{ jobId: string }>(`/api/cases/${encodeURIComponent(caseId)}/ingest`, {
      method: "POST",
      body: JSON.stringify({ imagePath, examiner }),
    });
  }

  async getIngestJob(jobId: string): Promise<IngestProgressEvent> {
    return this.request<IngestProgressEvent>(`/api/jobs/${encodeURIComponent(jobId)}`);
  }

  async listSystemDisks(): Promise<LocalSystemDisk[]> {
    return this.request<LocalSystemDisk[]>("/api/system/disks");
  }

  async subscribeIngestJob(
    jobId: string,
    onProgress: (event: IngestProgressEvent) => void,
    signal?: AbortSignal,
  ): Promise<IngestProgressEvent> {
    const cfg = await this.getConfig();
    const url = `${cfg.baseUrl}/api/jobs/${encodeURIComponent(jobId)}/events?token=${encodeURIComponent(cfg.token)}`;

    const resp = await this.fetchImpl(url, {
      headers: { Authorization: `Bearer ${cfg.token}` },
      signal,
    });
    if (!resp.ok || !resp.body) {
      throw new Error(`Failed to open SSE stream for job ${jobId} (${resp.status})`);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let lastEvent: IngestProgressEvent | null = null;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const chunks = buffer.split("\n\n");
      buffer = chunks.pop() ?? "";
      for (const chunk of chunks) {
        for (const line of chunk.split("\n")) {
          if (line.startsWith("data: ")) {
            const parsed = JSON.parse(line.slice(6)) as IngestProgressEvent;
            lastEvent = parsed;
            onProgress(parsed);
            if (
              parsed.status === "completed" ||
              parsed.status === "failed" ||
              parsed.status === "cancelled"
            ) {
              return parsed;
            }
          }
        }
      }
    }

    if (lastEvent) return lastEvent;
    return this.getIngestJob(jobId);
  }

  async cancelIngestJob(jobId: string): Promise<{ cancelled: boolean }> {
    return this.request<{ cancelled: boolean }>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
      method: "POST",
    });
  }

  async getCustodyLog(caseId: string): Promise<CustodyEntry[]> {
    return this.request<CustodyEntry[]>(`/api/cases/${encodeURIComponent(caseId)}/custody`);
  }

  async getTimeline(caseId: string): Promise<TimelineEvent[]> {
    return this.request<TimelineEvent[]>(`/api/cases/${encodeURIComponent(caseId)}/timeline`);
  }

  async getGraph(caseId: string): Promise<GraphData> {
    return this.request<GraphData>(`/api/cases/${encodeURIComponent(caseId)}/graph`);
  }

  async getFindings(caseId: string): Promise<Finding[]> {
    return this.request<Finding[]>(`/api/cases/${encodeURIComponent(caseId)}/findings`);
  }

  async getLogIntegrity(caseId: string): Promise<LogIntegrityData> {
    return this.request<LogIntegrityData>(`/api/cases/${encodeURIComponent(caseId)}/log-integrity`);
  }

  async getAttackReplay(caseId: string): Promise<AttackReplayStep[]> {
    return this.request<AttackReplayStep[]>(`/api/cases/${encodeURIComponent(caseId)}/replay`);
  }

  async getRules(): Promise<Rule[]> {
    return this.request<Rule[]>("/api/rules");
  }

  async toggleRule(ruleId: string, enabled: boolean): Promise<Rule> {
    return this.request<Rule>(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
  }

  async updateRuleCode(ruleId: string, code: string): Promise<Rule> {
    return this.request<Rule>(`/api/rules/${encodeURIComponent(ruleId)}/code`, {
      method: "PUT",
      body: JSON.stringify({ code }),
    });
  }

  async updateRuleParams(
    ruleId: string,
    params: Record<string, number | string | boolean>,
  ): Promise<Rule> {
    return this.request<Rule>(`/api/rules/${encodeURIComponent(ruleId)}/params`, {
      method: "PATCH",
      body: JSON.stringify({ params }),
    });
  }

  async reanalyzeCase(caseId: string): Promise<Record<string, number>> {
    return this.request<Record<string, number>>(
      `/api/cases/${encodeURIComponent(caseId)}/reanalyze`,
      { method: "POST" },
    );
  }

  async getReport(caseId: string): Promise<ReportData> {
    return this.request<ReportData>(`/api/cases/${encodeURIComponent(caseId)}/report`);
  }

  async exportReport(caseId: string, format: ReportExportFormat): Promise<Blob> {
    const cfg = await this.getConfig();
    const resp = await this.fetchImpl(
      `${cfg.baseUrl}/api/cases/${encodeURIComponent(caseId)}/report/export?format=${format}`,
      {
        headers: {
          Authorization: `Bearer ${cfg.token}`,
        },
      },
    );
    if (!resp.ok) {
      const text = await resp.text().catch(() => resp.statusText);
      throw new Error(`Report export failed (${resp.status}): ${text}`);
    }
    return resp.blob();
  }

  async getSettings(): Promise<AppSettings> {
    return this.request<AppSettings>("/api/settings");
  }

  async updateSettings(patch: Partial<AppSettings>): Promise<AppSettings> {
    return this.request<AppSettings>("/api/settings", {
      method: "PATCH",
      body: JSON.stringify(patch),
    });
  }

  async resetDemo(): Promise<Case[]> {
    return this.listCases();
  }
}
