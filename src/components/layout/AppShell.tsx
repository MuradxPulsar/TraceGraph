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
      <div className="flex h-screen w-screen overflow-hidden bg-[#050608] text-[#F4F6FA]">
        <Sidebar activeScreen={activeScreen} onSelectScreen={setActiveScreen} />

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <TopCaseBar
            activeCase={activeCase}
            inspectorOpen={inspectorOpen}
            onToggleInspector={() => setInspectorOpen(!inspectorOpen)}
          />

          <div className="flex min-h-0 flex-1 overflow-hidden">
            <main className="caspcore-workspace-bg relative flex-1 overflow-y-auto px-7 py-7 lg:px-9 lg:py-8">
              <motion.div
                key={activeScreen}
                initial={disableMotion ? false : { opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{
                  duration: disableMotion ? 0 : 0.22,
                  ease: [0.22, 1, 0.36, 1],
                }}
                className="h-full"
              >
                {children}
              </motion.div>
            </main>

            {inspectorOpen && (
              <motion.div
                key="inspector-drawer"
                initial={disableMotion ? false : { opacity: 0, x: 16 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{
                  duration: disableMotion ? 0 : 0.2,
                  ease: [0.22, 1, 0.36, 1],
                }}
                className="h-full shrink-0"
              >
                <InspectorPanel
                  open={inspectorOpen}
                  target={inspectorTarget}
                  onClose={() => setInspectorOpen(false)}
                />
              </motion.div>
            )}
          </div>
        </div>
      </div>
    </TooltipProvider>
  );
}
