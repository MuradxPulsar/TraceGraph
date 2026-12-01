import { motion, useReducedMotion } from "framer-motion";
import type { ReactNode } from "react";
import { InspectorPanel } from "@/components/layout/InspectorPanel";
import { Sidebar } from "@/components/layout/Sidebar";
import { TopCaseBar } from "@/components/layout/TopCaseBar";
import { TooltipProvider } from "@/components/ui/tooltip";
import { useTraceStore } from "@/store/useTraceStore";

export function AppShell({ children }: { children: ReactNode }) {
  const activeScreen = useTraceStore((s) => s.activeScreen);
  const setActiveScreen = useTraceStore((s) => s.setActiveScreen);
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const inspectorOpen = useTraceStore((s) => s.inspectorOpen);
  const setInspectorOpen = useTraceStore((s) => s.setInspectorOpen);
  const inspectorTarget = useTraceStore((s) => s.inspectorTarget);
  const reduceMotionOverride = useTraceStore((s) => s.settings?.reduceMotionOverride ?? false);
  const systemReducedMotion = useReducedMotion();
  const disableMotion = reduceMotionOverride || Boolean(systemReducedMotion);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0] ?? null;

  return (
    <TooltipProvider delayDuration={200}>
      <div className="flex h-screen w-screen overflow-hidden bg-[#0B0D12] text-[#E6E8EE]">
        <Sidebar activeScreen={activeScreen} onSelectScreen={setActiveScreen} />

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <TopCaseBar
            activeCase={activeCase}
            inspectorOpen={inspectorOpen}
            onToggleInspector={() => setInspectorOpen(!inspectorOpen)}
          />

          <div className="flex min-h-0 flex-1 overflow-hidden">
            <main className="relative flex-1 overflow-y-auto p-6">
              <motion.div
                key={activeScreen}
                initial={disableMotion ? false : { opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: disableMotion ? 0 : 0.16, ease: "easeOut" }}
                className="h-full"
              >
                {children}
              </motion.div>
            </main>

            <InspectorPanel
              open={inspectorOpen}
              target={inspectorTarget}
              onClose={() => setInspectorOpen(false)}
            />
          </div>
        </div>
      </div>
    </TooltipProvider>
  );
}
