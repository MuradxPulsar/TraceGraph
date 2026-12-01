import { create } from "zustand";
import { apiClient, type AddEvidenceInput, type CreateCaseInput } from "@/api/client";
import type {
  AppSettings,
  AttackReplayStep,
  Case,
  Evidence,
  Finding,
  GraphData,
  InspectorTarget,
  LogIntegrityData,
  ReportData,
  Rule,
  ScreenId,
  TimelineEvent,
} from "@/types/forensics";

interface TraceState {
  initialized: boolean;
  loading: boolean;
  error: string | null;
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
  inspectorOpen: boolean;
  inspectorTarget: InspectorTarget | null;

  initialize: () => Promise<void>;
  setActiveScreen: (screen: ScreenId) => void;
  selectCase: (caseId: string) => Promise<void>;
  createCase: (input: CreateCaseInput) => Promise<Case>;
  addEvidence: (caseId: string, input: AddEvidenceInput) => Promise<Evidence>;
  toggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  updateRuleCode: (ruleId: string, code: string) => Promise<void>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  resetDemo: () => Promise<void>;
  setInspectorOpen: (open: boolean) => void;
  inspectTarget: (target: InspectorTarget) => void;
}

async function loadCaseBundle(caseId: string) {
  const [evidence, timeline, graph, findings, logIntegrity, replaySteps, report] =
    await Promise.all([
      apiClient.listEvidence(caseId),
      apiClient.getTimeline(caseId),
      apiClient.getGraph(caseId),
      apiClient.getFindings(caseId),
      apiClient.getLogIntegrity(caseId),
      apiClient.getAttackReplay(caseId),
      apiClient.getReport(caseId),
    ]);
  return { evidence, timeline, graph, findings, logIntegrity, replaySteps, report };
}

export const useTraceStore = create<TraceState>((set, get) => ({
  initialized: false,
  loading: false,
  error: null,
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
  inspectorOpen: true,
  inspectorTarget: null,

  initialize: async () => {
    if (get().initialized || get().loading) return;
    set({ loading: true, error: null });
    try {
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
          cases,
          rules,
          settings,
        });
        return;
      }
      const bundle = await loadCaseBundle(defaultCase.id);
      const initialGhost =
        bundle.graph.nodes.find((n) => n.kind === "inference") ?? bundle.graph.nodes[0];
      set({
        initialized: true,
        loading: false,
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
        error: err instanceof Error ? err.message : "Failed to initialize TraceGraph data",
      });
    }
  },

  setActiveScreen: (screen) => set({ activeScreen: screen }),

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

  updateSettings: async (patch) => {
    const settings = await apiClient.updateSettings(patch);
    set({ settings });
  },

  resetDemo: async () => {
    set({ loading: true, error: null });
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
