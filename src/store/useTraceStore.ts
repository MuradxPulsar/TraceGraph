import { create } from "zustand";
import {
  apiClient,
  getApiMode,
  setApiMode,
  type AddEvidenceInput,
  type CreateCaseInput,
} from "@/api/client";
import type {
  AppSettings,
  AttackReplayStep,
  Case,
  CustodyEntry,
  DataMode,
  Evidence,
  Finding,
  GraphData,
  IngestProgressEvent,
  InspectorTarget,
  LogIntegrityData,
  ReportData,
  ReportExportFormat,
  Rule,
  ScreenId,
  TimelineEvent,
} from "@/types/forensics";

interface TraceState {
  initialized: boolean;
  loading: boolean;
  error: string | null;
  dataMode: DataMode;
  engineStatus: "mock" | "connected" | "error";
  activeScreen: ScreenId;
  cases: Case[];
  activeCaseId: string | null;
  evidence: Evidence[];
  timeline: TimelineEvent[];
  graph: GraphData;
  findings: Finding[];
  logIntegrity: LogIntegrityData | null;
  replaySteps: AttackReplayStep[];
  rules: Rule[];
  report: ReportData | null;
  settings: AppSettings | null;
  custodyLog: CustodyEntry[];
  inspectorOpen: boolean;
  inspectorTarget: InspectorTarget | null;

  initialize: () => Promise<void>;
  setActiveScreen: (screen: ScreenId) => void;
  setDataMode: (mode: DataMode) => Promise<void>;
  clearError: () => void;
  selectCase: (caseId: string) => Promise<void>;
  refreshActiveCase: () => Promise<void>;
  createCase: (input: CreateCaseInput) => Promise<Case>;
  addEvidence: (caseId: string, input: AddEvidenceInput) => Promise<Evidence>;
  runRealIngest: (
    caseId: string,
    imagePath: string,
    onProgress: (evt: IngestProgressEvent) => void,
    signal?: AbortSignal,
  ) => Promise<IngestProgressEvent>;
  cancelRealIngest: (jobId: string) => Promise<void>;
  toggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  updateRuleCode: (ruleId: string, code: string) => Promise<void>;
  updateRuleParams: (
    ruleId: string,
    params: Record<string, number | string | boolean>,
  ) => Promise<void>;
  reanalyzeActiveCase: () => Promise<void>;
  exportActiveReport: (format: ReportExportFormat) => Promise<Blob | null>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  resetDemo: () => Promise<void>;
  setInspectorOpen: (open: boolean) => void;
  inspectTarget: (target: InspectorTarget) => void;
}

async function loadCaseBundle(caseId: string) {
  const [evidence, timeline, graph, findings, logIntegrity, replaySteps, report, custodyLog] =
    await Promise.all([
      apiClient.listEvidence(caseId),
      apiClient.getTimeline(caseId),
      apiClient.getGraph(caseId),
      apiClient.getFindings(caseId),
      apiClient.getLogIntegrity(caseId),
      apiClient.getAttackReplay(caseId),
      apiClient.getReport(caseId),
      apiClient.getCustodyLog(caseId),
    ]);
  return { evidence, timeline, graph, findings, logIntegrity, replaySteps, report, custodyLog };
}

export const useTraceStore = create<TraceState>((set, get) => ({
  initialized: false,
  loading: false,
  error: null,
  dataMode: getApiMode(),
  engineStatus: "mock",
  activeScreen: "cases",
  cases: [],
  activeCaseId: null,
  evidence: [],
  timeline: [],
  graph: { nodes: [], edges: [] },
  findings: [],
  logIntegrity: null,
  replaySteps: [],
  rules: [],
  report: null,
  settings: null,
  custodyLog: [],
  inspectorOpen: true,
  inspectorTarget: null,

  initialize: async () => {
    if ((get().initialized && get().engineStatus !== "error") || get().loading) return;
    set({ loading: true, error: null });
    try {
      const mode = get().dataMode;
      if (mode === "real") {
        await apiClient.checkHealth();
      }
      const [cases, rules, settings] = await Promise.all([
        apiClient.listCases(),
        apiClient.getRules(),
        apiClient.getSettings(),
      ]);
      const defaultCase = cases.find((c) => c.isDemo) ?? cases[0] ?? null;
      if (!defaultCase) {
        set({
          initialized: true,
          loading: false,
          engineStatus: mode === "real" ? "connected" : "mock",
          cases,
          rules,
          settings,
          activeCaseId: null,
          evidence: [],
          timeline: [],
          graph: { nodes: [], edges: [] },
          findings: [],
          logIntegrity: null,
          replaySteps: [],
          report: null,
          custodyLog: [],
          inspectorTarget: null,
        });
        return;
      }
      const bundle = await loadCaseBundle(defaultCase.id);
      const initialGhost =
        bundle.graph.nodes.find((n) => n.kind === "inference") ?? bundle.graph.nodes[0];
      set({
        initialized: true,
        loading: false,
        engineStatus: mode === "real" ? "connected" : "mock",
        cases,
        rules,
        settings,
        activeCaseId: defaultCase.id,
        ...bundle,
        inspectorTarget: initialGhost ? { type: "node", item: initialGhost } : null,
      });
    } catch (err) {
      set({
        loading: false,
        engineStatus: get().dataMode === "real" ? "error" : "mock",
        error: err instanceof Error ? err.message : "Failed to initialize TraceGraph engine",
      });
    }
  },

  setActiveScreen: (screen) => set({ activeScreen: screen }),

  clearError: () => set({ error: null }),

  setDataMode: async (mode) => {
    setApiMode(mode);
    set({
      dataMode: mode,
      loading: true,
      error: null,
      engineStatus: mode === "demo" ? "mock" : "connected",
    });
    try {
      if (mode === "real") {
        await apiClient.checkHealth();
      }
      const [cases, rules, settings] = await Promise.all([
        apiClient.listCases(),
        apiClient.getRules(),
        apiClient.getSettings(),
      ]);
      const nextCase = cases.find((c) => c.isDemo) ?? cases[0] ?? null;
      if (!nextCase) {
        set({
          initialized: true,
          loading: false,
          cases,
          rules,
          settings,
          activeCaseId: null,
          evidence: [],
          timeline: [],
          graph: { nodes: [], edges: [] },
          findings: [],
          logIntegrity: null,
          replaySteps: [],
          report: null,
          custodyLog: [],
          inspectorTarget: null,
        });
        return;
      }
      const bundle = await loadCaseBundle(nextCase.id);
      const firstNode =
        bundle.graph.nodes.find((n) => n.kind === "inference") ?? bundle.graph.nodes[0];
      set({
        initialized: true,
        loading: false,
        cases,
        rules,
        settings,
        activeCaseId: nextCase.id,
        ...bundle,
        inspectorTarget: firstNode ? { type: "node", item: firstNode } : null,
      });
    } catch (err) {
      set({
        loading: false,
        engineStatus: mode === "real" ? "error" : "mock",
        error:
          err instanceof Error ? err.message : "Unable to connect to local Python forensic engine.",
      });
    }
  },

  selectCase: async (caseId) => {
    set({ loading: true, error: null, activeCaseId: caseId });
    try {
      const bundle = await loadCaseBundle(caseId);
      const firstNode =
        bundle.graph.nodes.find((n) => n.kind === "inference") ?? bundle.graph.nodes[0];
      set({
        loading: false,
        ...bundle,
        inspectorTarget: firstNode ? { type: "node", item: firstNode } : null,
      });
    } catch (err) {
      set({
        loading: false,
        error: err instanceof Error ? err.message : "Failed to load selected case",
      });
    }
  },

  refreshActiveCase: async () => {
    const activeCaseId = get().activeCaseId;
    const cases = await apiClient.listCases();
    if (!activeCaseId) {
      set({ cases });
      return;
    }
    const bundle = await loadCaseBundle(activeCaseId);
    const firstNode =
      bundle.graph.nodes.find((n) => n.kind === "inference") ?? bundle.graph.nodes[0];
    set({
      cases,
      ...bundle,
      inspectorTarget: firstNode ? { type: "node", item: firstNode } : get().inspectorTarget,
    });
  },

  createCase: async (input) => {
    const created = await apiClient.createCase(input);
    const cases = await apiClient.listCases();
    const bundle = await loadCaseBundle(created.id);
    set({
      cases,
      activeCaseId: created.id,
      ...bundle,
      inspectorTarget: bundle.graph.nodes[0] ? { type: "node", item: bundle.graph.nodes[0] } : null,
    });
    return created;
  },

  addEvidence: async (caseId, input) => {
    const added = await apiClient.addEvidence(caseId, input);
    const [cases, evidence] = await Promise.all([
      apiClient.listCases(),
      apiClient.listEvidence(caseId),
    ]);
    set({ cases, evidence });
    return added;
  },

  runRealIngest: async (caseId, imagePath, onProgress, signal) => {
    const { jobId } = await apiClient.startIngestJob(caseId, imagePath);
    const finalEvent = await apiClient.subscribeIngestJob(jobId, onProgress, signal);
    if (finalEvent.status === "completed") {
      await get().refreshActiveCase();
    }
    return finalEvent;
  },

  cancelRealIngest: async (jobId) => {
    await apiClient.cancelIngestJob(jobId);
  },

  toggleRule: async (ruleId, enabled) => {
    const updated = await apiClient.toggleRule(ruleId, enabled);
    set((state) => ({
      rules: state.rules.map((r) => (r.id === ruleId ? updated : r)),
    }));
  },

  updateRuleCode: async (ruleId, code) => {
    const updated = await apiClient.updateRuleCode(ruleId, code);
    set((state) => ({
      rules: state.rules.map((r) => (r.id === ruleId ? updated : r)),
    }));
  },

  updateRuleParams: async (ruleId, params) => {
    const updated = await apiClient.updateRuleParams(ruleId, params);
    set((state) => ({
      rules: state.rules.map((r) => (r.id === ruleId ? updated : r)),
    }));
  },

  reanalyzeActiveCase: async () => {
    const { activeCaseId, refreshActiveCase } = get();
    if (!activeCaseId) return;
    await apiClient.reanalyzeCase(activeCaseId);
    await refreshActiveCase();
  },

  exportActiveReport: async (format) => {
    const { activeCaseId } = get();
    if (!activeCaseId) return null;
    return apiClient.exportReport(activeCaseId, format);
  },

  updateSettings: async (patch) => {
    const settings = await apiClient.updateSettings(patch);
    set({ settings });
  },

  resetDemo: async () => {
    setApiMode("demo");
    set({ loading: true, error: null, dataMode: "demo", engineStatus: "mock" });
    const cases = await apiClient.resetDemo();
    const settings = await apiClient.getSettings();
    const rules = await apiClient.getRules();
    const demo = cases.find((c) => c.isDemo) ?? cases[0];
    if (demo) {
      const bundle = await loadCaseBundle(demo.id);
      const firstGhost = bundle.graph.nodes.find((n) => n.kind === "inference");
      set({
        loading: false,
        cases,
        rules,
        settings,
        activeCaseId: demo.id,
        ...bundle,
        inspectorTarget: firstGhost ? { type: "node", item: firstGhost } : null,
      });
    } else {
      set({ loading: false, cases, rules, settings });
    }
  },

  setInspectorOpen: (open) => set({ inspectorOpen: open }),

  inspectTarget: (target) =>
    set((state) => ({
      inspectorTarget: target,
      inspectorOpen:
        (state.settings?.autoOpenInspectorOnSelect ?? true) ? true : state.inspectorOpen,
    })),
}));
