import { useEffect } from "react";
import { AppShell } from "@/components/layout/AppShell";
import { CaseManagerView } from "@/features/cases/CaseManagerView";
import { EvidenceWizardView } from "@/features/evidence/EvidenceWizardView";
import { GhostGraphView } from "@/features/graph/GhostGraphView";
import { AttackReplayView } from "@/features/replay/AttackReplayView";
import { MilestoneWorkspace } from "@/features/scaffold/MilestoneWorkspace";
import { TimelineView } from "@/features/timeline/TimelineView";
import { useTraceStore } from "@/store/useTraceStore";

export function App() {
  const initialize = useTraceStore((s) => s.initialize);
  const activeScreen = useTraceStore((s) => s.activeScreen);
  const error = useTraceStore((s) => s.error);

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
      case "replay":
        return <AttackReplayView />;
      default:
        return <MilestoneWorkspace />;
    }
  };

  return (
    <AppShell>
      {error ? (
        <div
          role="alert"
          className="rounded-[10px] border border-[#FF4D5E]/50 bg-[#FF4D5E]/10 p-4 text-sm text-[#FF4D5E]"
        >
          {error}
        </div>
      ) : (
        renderScreen()
      )}
    </AppShell>
  );
}

export default App;
