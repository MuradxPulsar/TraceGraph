import { CheckCircle2, Cpu, Info, RotateCcw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";

export function SettingsView() {
  const settings = useTraceStore((s) => s.settings);
  const updateSettings = useTraceStore((s) => s.updateSettings);
  const resetDemo = useTraceStore((s) => s.resetDemo);
  const dataMode = useTraceStore((s) => s.dataMode);
  const engineStatus = useTraceStore((s) => s.engineStatus);
  const setDataMode = useTraceStore((s) => s.setDataMode);

  const [resetMessage, setResetMessage] = useState<string | null>(null);

  const handleResetDemo = async () => {
    await resetDemo();
    setResetMessage("Demo Case WIN-LAB01 restored to deterministic baseline.");
  };

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-5">
      <div>
        <div className="mb-1 flex items-center gap-2">
          <Badge variant="accent">Screen 10</Badge>
          <span className="font-forensic text-xs text-[#8A91A3]">
            Workstation Preferences &amp; Demo Controls
          </span>
        </div>
        <h2
          data-testid="screen-heading"
          className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
        >
          Settings &amp; About
        </h2>
        <p className="mt-1 text-sm text-[#8A91A3]">
          Configure dark-room ergonomics, reduced motion, and reset the fictional WIN-LAB01 Demo
          Case.
        </p>
      </div>

      {/* Data Source Toggle (Demo data / Real data) */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-[#7C5CFF]" />
                Forensic Data Source
              </CardTitle>
              <CardDescription>
                Switch between deterministic Demo data (WIN-LAB01) and the local Dissect + FastAPI
                Real data engine.
              </CardDescription>
            </div>
            <Badge
              data-testid="engine-status-badge"
              variant={
                engineStatus === "connected"
                  ? "verified"
                  : engineStatus === "error"
                    ? "tamper"
                    : "neutral"
              }
            >
              {engineStatus === "connected"
                ? "Real Engine Connected"
                : engineStatus === "error"
                  ? "Engine Unreachable"
                  : "Demo Mock Active"}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-[#8A91A3]">
            Active client:{" "}
            <span className="font-forensic text-[#E6E8EE]">
              {dataMode === "real" ? "HttpClient (127.0.0.1)" : "MockClient (Seeded PRNG)"}
            </span>
          </div>
          <div className="inline-flex rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-1">
            <button
              type="button"
              data-testid="data-mode-demo-btn"
              onClick={() => void setDataMode("demo")}
              className={cn(
                "rounded-[8px] px-3 py-1.5 text-xs font-medium transition-colors duration-150",
                dataMode === "demo"
                  ? "bg-[#7C5CFF] text-white"
                  : "text-[#8A91A3] hover:text-[#E6E8EE]",
              )}
            >
              Demo data
            </button>
            <button
              type="button"
              data-testid="data-mode-real-btn"
              onClick={() => void setDataMode("real")}
              className={cn(
                "rounded-[8px] px-3 py-1.5 text-xs font-medium transition-colors duration-150",
                dataMode === "real"
                  ? "bg-[#2ECC8F]/20 text-[#2ECC8F]"
                  : "text-[#8A91A3] hover:text-[#E6E8EE]",
              )}
            >
              Real data
            </button>
          </div>
        </CardContent>
      </Card>

      {/* Workstation Preferences */}
      {settings && (
        <Card>
          <CardHeader>
            <CardTitle>Workstation Display &amp; Interaction</CardTitle>
            <CardDescription>
              All preferences persist through the active TraceGraphClient session.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col divide-y divide-[#1E2330]">
            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-sm font-medium text-[#E6E8EE]">Reduce Motion Override</div>
                <div className="text-xs text-[#8A91A3]">
                  Disables screen transitions and Ghost Node pulse animations alongside OS{" "}
                  <span className="font-forensic">prefers-reduced-motion</span>.
                </div>
              </div>
              <Switch
                aria-label="Reduce Motion Override"
                data-testid="setting-reduce-motion-switch"
                checked={settings.reduceMotionOverride}
                onCheckedChange={(checked) =>
                  void updateSettings({ reduceMotionOverride: checked })
                }
              />
            </div>

            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-sm font-medium text-[#E6E8EE]">
                  Show Benign Baseline by Default
                </div>
                <div className="text-xs text-[#8A91A3]">
                  Includes the 500+ benign Windows telemetry events when opening Timeline.
                </div>
              </div>
              <Switch
                aria-label="Show Benign Baseline by Default"
                data-testid="setting-benign-baseline-switch"
                checked={settings.showBenignBaseline}
                onCheckedChange={(checked) => void updateSettings({ showBenignBaseline: checked })}
              />
            </div>

            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-sm font-medium text-[#E6E8EE]">
                  Auto-Open Inspector on Selection
                </div>
                <div className="text-xs text-[#8A91A3]">
                  Automatically expands the right provenance Inspector when clicking an event or
                  node.
                </div>
              </div>
              <Switch
                aria-label="Auto-Open Inspector on Selection"
                data-testid="setting-auto-inspector-switch"
                checked={settings.autoOpenInspectorOnSelect}
                onCheckedChange={(checked) =>
                  void updateSettings({ autoOpenInspectorOnSelect: checked })
                }
              />
            </div>
          </CardContent>
        </Card>
      )}

      {/* Demo Case Reset */}
      <Card>
        <CardHeader>
          <CardTitle>Demo Scenario &amp; Data Boundary</CardTitle>
          <CardDescription>
            Restore all mock cases, evidence collections, rules, and findings to the seeded{" "}
            <span className="font-forensic">WIN-LAB01</span> state.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs text-[#8A91A3]">
            <ShieldCheck className="h-4 w-4 text-[#2ECC8F]" />
            Mock-only mode active · Zero external network calls · All timestamps in UTC
          </div>

          <Button
            variant="secondary"
            size="sm"
            data-testid="reset-demo-btn"
            onClick={() => void handleResetDemo()}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset Demo Case
          </Button>
        </CardContent>

        {resetMessage && (
          <div
            data-testid="reset-demo-notice"
            className="mx-4 mb-4 flex items-center gap-1.5 text-xs text-[#2ECC8F]"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            {resetMessage}
          </div>
        )}
      </Card>

      {/* About TraceGraph */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Info className="h-4 w-4 text-[#7C5CFF]" />
            About TraceGraph
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
          <div className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] p-3">
            <div className="text-[#8A91A3]">Version &amp; Author</div>
            <div className="mt-0.5 font-forensic text-[#E6E8EE]">
              TraceGraph v0.1.0 · MS Edition (Murad Seferov / @MuradxPulsar)
            </div>
          </div>
          <div className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] p-3">
            <div className="text-[#8A91A3]">Client API Boundary &amp; License</div>
            <div className="mt-0.5 font-forensic text-[#E6E8EE]">
              src/api/client.ts → {dataMode === "real" ? "HttpClient (Dissect)" : "MockClient"} · Apache-2.0
            </div>
          </div>
          <div className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] p-3 sm:col-span-2">
            <div className="text-[#8A91A3]">Enforced Forensic Honesty Rules</div>
            <div className="mt-1 text-[#E6E8EE]">
              1) Reconstructed nodes/events/findings always show an{" "}
              <span className="text-[#FF4D5E]">Inference</span> badge · 2) ShimCache &amp; Amcache
              always labeled &ldquo;presence evidence, not proof of execution&rdquo; · 3) SRUM
              always displayed as hourly UTC windows · 4) Inspector always displays source artifacts
              and confidence.
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
