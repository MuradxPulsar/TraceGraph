import type { AddEvidenceInput, CreateCaseInput, TraceGraphClient } from "@/api/client";
import {
  createDemoCases,
  createDemoEvidence,
  createDemoFindings,
  createDemoGraphs,
  createDemoLogIntegrity,
  createDemoReplaySteps,
  createDemoReport,
  createDemoRules,
  createDemoTimelines,
  INITIAL_SETTINGS,
} from "@/api/mockData";
import { buildSimplePdfBlob, formatReportAsTextLines } from "@/lib/pdfExport";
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

export class MockClient implements TraceGraphClient {
  private cases: Case[] = [];
  private evidenceByCase: Record<string, Evidence[]> = {};
  private timelinesByCase: Record<string, TimelineEvent[]> = {};
  private graphsByCase: Record<string, GraphData> = {};
  private findingsByCase: Record<string, Finding[]> = {};
  private logIntegrityByCase: Record<string, LogIntegrityData> = {};
  private replayStepsByCase: Record<string, AttackReplayStep[]> = {};
  private rules: Rule[] = [];
  private settings: AppSettings = { ...INITIAL_SETTINGS };

  constructor() {
    this.seedAll();
  }

  private seedAll(): void {
    this.cases = createDemoCases();
    this.evidenceByCase = createDemoEvidence();
    this.timelinesByCase = createDemoTimelines();
    this.graphsByCase = createDemoGraphs();
    this.findingsByCase = createDemoFindings();
    this.logIntegrityByCase = createDemoLogIntegrity();
    this.replayStepsByCase = createDemoReplaySteps();
    this.rules = createDemoRules();
    this.settings = { ...INITIAL_SETTINGS };
  }

  async listCases(): Promise<Case[]> {
    return Promise.resolve([...this.cases]);
  }

  async createCase(input: CreateCaseInput): Promise<Case> {
    const nowIso = "2026-11-30T04:30:00.000Z";
    const id = `case-${Date.now().toString(36)}`;
    const newCase: Case = {
      id,
      name: input.name.trim(),
      hostName: input.hostName.trim() || "WIN-NEW01",
      osVersion: input.osVersion?.trim() || "Windows 11 Pro 24H2",
      examiner: input.examiner.trim() || "Lab Examiner",
      createdAt: nowIso,
      updatedAt: nowIso,
      evidenceHash: "0000000000000000000000000000000000000000000000000000000000000000",
      integrityStatus: "verified",
      summary: input.summary?.trim() || "New triage case awaiting forensic collection.",
      isDemo: false,
      stats: {
        totalEvents: 0,
        ghostNodes: 0,
        findingsCritical: 0,
        logGaps: 0,
      },
    };
    this.cases = [newCase, ...this.cases];
    this.evidenceByCase[id] = [];
    this.timelinesByCase[id] = [];
    this.graphsByCase[id] = {
      nodes: [
        {
          id: `node-host-${id}`,
          label: newCase.hostName,
          nodeType: "host",
          sources: ["MFT"],
          kind: "fact",
          confidence: "high",
          timeWindow: { start: nowIso, end: nowIso },
          summary: "Host placeholder created with case.",
          metadata: { hostname: newCase.hostName },
        },
      ],
      edges: [],
    };
    this.findingsByCase[id] = [];
    this.logIntegrityByCase[id] = {
      caseId: id,
      usnResetDetected: false,
      usnFirstRecordAt: nowIso,
      usnExpectedEarliestAt: nowIso,
      channels: [],
      gaps: [],
    };
    this.replayStepsByCase[id] = [];
    return Promise.resolve(newCase);
  }

  async listEvidence(caseId: string): Promise<Evidence[]> {
    return Promise.resolve([...(this.evidenceByCase[caseId] ?? [])]);
  }

  async addEvidence(caseId: string, input: AddEvidenceInput): Promise<Evidence> {
    const nowIso = "2026-11-30T04:32:00.000Z";
    const ev: Evidence = {
      id: `ev-${Date.now().toString(36)}`,
      caseId,
      filename: input.filename,
      sizeBytes: input.sizeBytes,
      sha256: input.sha256,
      acquiredAt: nowIso,
      imageType: input.imageType,
      detectedArtifacts: input.detectedArtifacts,
    };
    this.evidenceByCase[caseId] = [ev, ...(this.evidenceByCase[caseId] ?? [])];
    this.cases = this.cases.map((c) =>
      c.id === caseId
        ? {
            ...c,
            evidenceHash: input.sha256,
            updatedAt: nowIso,
          }
        : c,
    );
    return Promise.resolve(ev);
  }

  async getTimeline(caseId: string): Promise<TimelineEvent[]> {
    return Promise.resolve([...(this.timelinesByCase[caseId] ?? [])]);
  }

  async getGraph(caseId: string): Promise<GraphData> {
    const graph = this.graphsByCase[caseId] ?? { nodes: [], edges: [] };
    return Promise.resolve({
      nodes: [...graph.nodes],
      edges: [...graph.edges],
    });
  }

  async getFindings(caseId: string): Promise<Finding[]> {
    return Promise.resolve([...(this.findingsByCase[caseId] ?? [])]);
  }

  async getLogIntegrity(caseId: string): Promise<LogIntegrityData> {
    const data = this.logIntegrityByCase[caseId] ?? {
      caseId,
      usnResetDetected: false,
      usnFirstRecordAt: "2026-11-30T00:00:00.000Z",
      usnExpectedEarliestAt: "2026-11-30T00:00:00.000Z",
      channels: [],
      gaps: [],
    };
    return Promise.resolve(data);
  }

  async getAttackReplay(caseId: string): Promise<AttackReplayStep[]> {
    return Promise.resolve([...(this.replayStepsByCase[caseId] ?? [])]);
  }

  async getRules(): Promise<Rule[]> {
    return Promise.resolve([...this.rules]);
  }

  async toggleRule(ruleId: string, enabled: boolean): Promise<Rule> {
    let updated: Rule | undefined;
    this.rules = this.rules.map((r) => {
      if (r.id === ruleId) {
        updated = { ...r, enabled, lastModifiedAt: "2026-11-30T04:35:00.000Z" };
        return updated;
      }
      return r;
    });
    if (!updated) {
      throw new Error(`Rule not found: ${ruleId}`);
    }
    return Promise.resolve(updated);
  }

  async updateRuleCode(ruleId: string, code: string): Promise<Rule> {
    let updated: Rule | undefined;
    this.rules = this.rules.map((r) => {
      if (r.id === ruleId) {
        updated = { ...r, code, lastModifiedAt: "2026-11-30T04:36:00.000Z" };
        return updated;
      }
      return r;
    });
    if (!updated) {
      throw new Error(`Rule not found: ${ruleId}`);
    }
    return Promise.resolve(updated);
  }

  async updateRuleParams(
    ruleId: string,
    params: Record<string, number | string | boolean>,
  ): Promise<Rule> {
    let updated: Rule | undefined;
    this.rules = this.rules.map((r) => {
      if (r.id === ruleId) {
        updated = { ...r, params: { ...params }, lastModifiedAt: "2026-11-30T04:36:00.000Z" };
        return updated;
      }
      return r;
    });
    if (!updated) {
      throw new Error(`Rule not found: ${ruleId}`);
    }
    return Promise.resolve(updated);
  }

  async reanalyzeCase(_caseId: string): Promise<Record<string, number>> {
    return Promise.resolve({ findings_count: 0 });
  }

  async getReport(caseId: string): Promise<ReportData> {
    const caseObj = this.cases.find((c) => c.id === caseId);
    if (!caseObj) {
      throw new Error(`Case not found: ${caseId}`);
    }
    const findings = this.findingsByCase[caseId] ?? [];
    const evList = this.evidenceByCase[caseId] ?? [];
    const graph = this.graphsByCase[caseId] ?? { nodes: [], edges: [] };
    const ghostNodes = graph.nodes
      .filter((n) => n.kind === "inference")
      .map((n) => ({
        id: n.id,
        label: n.label,
        mitreId: n.mitreId,
        confidence: n.confidence,
        windowStart: n.timeWindow.start,
        windowEnd: n.timeWindow.end,
        sources: n.sources,
        summary: n.why ?? n.summary,
      }));
    const base = createDemoReport(caseObj, findings);
    return Promise.resolve({
      ...base,
      caseName: caseObj.name,
      hostName: caseObj.hostName,
      osVersion: caseObj.osVersion,
      examiner: caseObj.examiner,
      readOnlyVerified: evList.length > 0 && caseObj.evidenceHash !== "0".repeat(64),
      ghostNodes,
      citedNarrative: findings.map(
        (f) =>
          `[${f.kind === "inference" ? "Inference" : "Fact"} | confidence=${f.confidence}] Finding ${f.id} (evidence ${evList[0]?.id ?? "ev-demo"}, sources ${f.sources.join(", ")}): ${f.description}`,
      ),
      findingsTimeline: findings.map((f) => ({
        findingId: f.id,
        evidenceId: evList[0]?.id ?? "ev-demo",
        title: f.title,
        kind: f.kind,
        severity: f.severity,
        confidence: f.confidence,
        mitreId: f.mitreId,
        sources: f.sources,
        windowStart: f.timeWindow.start,
        windowEnd: f.timeWindow.end,
        why: f.why ?? f.description,
        knownFalsePositives: f.knownFalsePositives,
      })),
      limitations: [
        "SSD TRIM / Block Reclamation: SSDs with TRIM enabled may permanently zero deleted blocks.",
        "Event Log Service Kill: Absence of EVTX events is treated as an Inference.",
        "Unparsed / Absent Sources: Simulated collection (BAM hive absent).",
        "Presence vs. Execution: ShimCache and Amcache entries represent presence evidence, not proof of execution.",
      ],
      evidenceHashes: evList.map((e) => ({
        evidenceId: e.id,
        filename: e.filename,
        imageType: e.imageType,
        sizeBytes: e.sizeBytes,
        sha256: e.sha256,
        acquiredAt: e.acquiredAt,
      })),
      custodyRows: await this.getCustodyLog(caseId),
    });
  }

  async exportReport(caseId: string, format: ReportExportFormat): Promise<Blob> {
    const caseObj = this.cases.find((c) => c.id === caseId);
    if (!caseObj) {
      throw new Error(`Case not found: ${caseId}`);
    }
    const report = await this.getReport(caseId);
    const findings = this.findingsByCase[caseId] ?? [];
    const evidence = this.evidenceByCase[caseId] ?? [];
    const custody = await this.getCustodyLog(caseId);
    if (format === "pdf") {
      return buildSimplePdfBlob(
        `TraceGraph by CaspCore Report: ${caseObj.name}`,
        formatReportAsTextLines(caseObj, report, findings, evidence, custody),
      );
    }
    if (format === "json") {
      const jsonPayload = JSON.stringify(
        { generator: "TraceGraph v1.0 by CaspCore", ...report },
        null,
        2,
      );
      return new Blob([jsonPayload], { type: "application/json;charset=utf-8" });
    }
    if (format === "csv") {
      const csvEscape = (v: unknown) => `"${String(v ?? "").replaceAll('"', '""')}"`;
      const header = [
        "case_id",
        "host_name",
        "evidence_sha256",
        "finding_id",
        "kind",
        "severity",
        "confidence",
        "mitre_id",
        "sources",
        "window_start",
        "window_end",
        "title",
        "why",
      ].join(",");
      const rows = (report.findingsTimeline ?? []).map((f) =>
        [
          caseObj.id,
          caseObj.hostName,
          caseObj.evidenceHash,
          f.findingId,
          f.kind,
          f.severity,
          f.confidence,
          f.mitreId ?? "",
          f.sources.join(";"),
          f.windowStart,
          f.windowEnd,
          f.title,
          f.why,
        ]
          .map(csvEscape)
          .join(","),
      );
      return new Blob([[header, ...rows].join("\n")], { type: "text/csv;charset=utf-8" });
    }
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>${caseObj.name} — TraceGraph by CaspCore Report</title></head><body><h1>TraceGraph v1.0 by CaspCore — ${caseObj.name}</h1><p>Host: ${caseObj.hostName} | SHA-256: ${caseObj.evidenceHash}</p><p>${report.executiveSummary}</p><ul>${(report.limitations ?? []).map((l) => `<li>${l}</li>`).join("")}</ul></body></html>`;
    return new Blob([html], { type: "text/html;charset=utf-8" });
  }

  async getSettings(): Promise<AppSettings> {
    return Promise.resolve({ ...this.settings });
  }

  async updateSettings(patch: Partial<AppSettings>): Promise<AppSettings> {
    this.settings = { ...this.settings, ...patch };
    return Promise.resolve({ ...this.settings });
  }

  async resetDemo(): Promise<Case[]> {
    this.seedAll();
    return Promise.resolve([...this.cases]);
  }

  async checkHealth(): Promise<{ status: string; version?: string }> {
    return Promise.resolve({ status: "mock", version: "0.1.0" });
  }

  async startIngestJob(
    caseId: string,
    imagePath: string,
    _examiner?: string,
  ): Promise<{ jobId: string }> {
    return Promise.resolve({ jobId: `mock-job-${caseId}-${imagePath.length}` });
  }

  async subscribeIngestJob(
    jobId: string,
    onProgress: (event: IngestProgressEvent) => void,
  ): Promise<IngestProgressEvent> {
    const done: IngestProgressEvent = {
      jobId,
      caseId: this.cases[0]?.id ?? "case-win-lab01",
      status: "completed",
      stage: "completed",
      progress: 100,
      message: "Mock ingest complete",
    };
    onProgress(done);
    return Promise.resolve(done);
  }

  async cancelIngestJob(_jobId: string): Promise<{ cancelled: boolean }> {
    return Promise.resolve({ cancelled: true });
  }

  async listSystemDisks(): Promise<LocalSystemDisk[]> {
    return Promise.resolve([]);
  }

  async getCustodyLog(caseId: string): Promise<CustodyEntry[]> {
    return Promise.resolve([
      {
        id: 1,
        caseId,
        evidenceId: null,
        who: "A. Mercer (Lab IR)",
        what: "DEMO_CASE_INITIALIZED",
        whenUtc: "2026-11-30T04:05:00.000Z",
        sha256: null,
        details: { mode: "demo" },
      },
    ]);
  }
}
