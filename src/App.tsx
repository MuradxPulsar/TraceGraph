import { useEffect } from "react";
import { AppShell } from "@/components/layout/AppShell";
import { MilestoneWorkspace } from "@/features/scaffold/MilestoneWorkspace";
import { useTraceStore } from "@/store/useTraceStore";

export function App() {
  const initialize = useTraceStore((s) => s.initialize);
  const error = useTraceStore((s) => s.error);

  useEffect(() => {
    void initialize();
  }, [initialize]);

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
        <MilestoneWorkspace />
      )}
    </AppShell>
  );
}

export default App;
