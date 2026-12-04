import { useEffect, useState } from "react";
import { AppShell } from "@/components/layout/AppShell";
import {
  CaspCoreLoadingOverlay,
  CaspCoreMiniSpinner,
} from "@/components/shared/CaspCoreLoadingOverlay";
import { LaunchSplash } from "@/components/shared/LaunchSplash";
import { Button } from "@/components/ui/button";
import { CaseManagerView } from "@/features/cases/CaseManagerView";
import { EvidenceWizardView } from "@/features/evidence/EvidenceWizardView";
import { FindingsView } from "@/features/findings/FindingsView";
import { GhostGraphView } from "@/features/graph/GhostGraphView";
import { LogIntegrityView } from "@/features/log-integrity/LogIntegrityView";
import { AttackReplayView } from "@/features/replay/AttackReplayView";
import { ReportView } from "@/features/report/ReportView";
import { RuleEditorView } from "@/features/rules/RuleEditorView";
import { SettingsView } from "@/features/settings/SettingsView";
import { TimelineView } from "@/features/timeline/TimelineView";
import { useTraceStore } from "@/store/useTraceStore";

export function App() {
  const initialize = useTraceStore((s) => s.initialize);
  const activeScreen = useTraceStore((s) => s.activeScreen);
  const initialized = useTraceStore((s) => s.initialized);
  const loading = useTraceStore((s) => s.loading);
  const error = useTraceStore((s) => s.error);
  const clearError = useTraceStore((s) => s.clearError);
  const [showSplash, setShowSplash] = useState(() => import.meta.env.MODE !== "test");

  useEffect(() => {
    void initialize();
  }, [initialize]);

  const renderScreen = () => {
    switch (activeScreen) {
      case "cases":
        return <CaseManagerView />;
      case "evidence":
        return <EvidenceWizardView />;
      case "timeline":
        return <TimelineView />;
      case "graph":
        return <GhostGraphView />;
      case "log-integrity":
        return <LogIntegrityView />;
      case "findings":
        return <FindingsView />;
      case "replay":
        return <AttackReplayView />;
      case "rules":
        return <RuleEditorView />;
      case "report":
        return <ReportView />;
      case "settings":
        return <SettingsView />;
    }
  };

  return (
    <>
      {showSplash && <LaunchSplash onComplete={() => setShowSplash(false)} />}
      <CaspCoreLoadingOverlay
        visible={loading && !initialized && !showSplash && !error}
        label="Sistemə və diskə bağlanır..."
        sublabel="Read-only forensic engine & local host volumes initializing"
      />
      {loading && initialized && !showSplash && !error && (
        <div
          role="status"
          aria-live="polite"
          data-testid="caspcore-mini-loader"
          className="pointer-events-none fixed bottom-5 right-6 z-40 inline-flex items-center gap-2 rounded-full border border-white/10 bg-[#080B10]/90 px-3.5 py-1.5 text-xs text-[#C8D0DC] shadow-lg backdrop-blur-md"
        >
          <CaspCoreMiniSpinner size={16} />
          <span>Yüklənir...</span>
        </div>
      )}
      <AppShell>
      {error && (
        <div
          role="alert"
          data-testid="global-error-banner"
          className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#F59E0B]/50 bg-[#F59E0B]/10 px-4 py-3 text-xs text-[#F59E0B]"
        >
          <span>{error}</span>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="secondary" onClick={() => void initialize()}>
              Retry Connection
            </Button>
            <Button size="sm" variant="ghost" onClick={clearError}>
              Dismiss
            </Button>
          </div>
        </div>
      )}
      {renderScreen()}
    </AppShell>
    </>
  );
}

export default App;
