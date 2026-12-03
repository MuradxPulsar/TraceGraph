import { Cpu, RefreshCw } from "lucide-react";
import { CaspCoreMark } from "@/components/shared/CaspCoreMark";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { useTraceStore } from "@/store/useTraceStore";

export function SettingsView() {
  const settings = useTraceStore((s) => s.settings);
  const updateSettings = useTraceStore((s) => s.updateSettings);
  const engineStatus = useTraceStore((s) => s.engineStatus);
  const initialize = useTraceStore((s) => s.initialize);

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div>
        <div className="mb-1 flex items-center gap-2">
          <span className="font-forensic text-xs text-[#8B94A7]">
            Workspace &amp; Engine Configuration
          </span>
        </div>
        <h2
          data-testid="screen-heading"
          className="text-xl font-semibold tracking-tight text-[#F4F6FA]"
        >
          Settings
        </h2>
        <p className="mt-1 text-sm text-[#8B94A7]">
          Monitor the local Dissect analysis engine and configure workstation interaction behavior.
        </p>
      </div>

      {/* Local Forensic Engine Status */}
      <Card data-testid="data-source-card">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-[#2388F5]" />
                Local Forensic Engine
              </CardTitle>
              <CardDescription>
                Offline Dissect + FastAPI read-only analysis service bound strictly to 127.0.0.1.
              </CardDescription>
            </div>
            <Badge
              variant={engineStatus === "connected" ? "verified" : "tamper"}
              data-testid="engine-status-badge"
            >
              {engineStatus === "connected" ? "Engine Connected" : "Engine Offline"}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center justify-between gap-4">
          <div className="text-xs text-[#8B94A7]">
            Endpoint: <span className="font-forensic text-[#F4F6FA]">127.0.0.1 (Read-Only Dissect + SQLite)</span>
          </div>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            data-testid="retry-engine-btn"
            onClick={() => void initialize()}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Reconnect Engine
          </Button>
        </CardContent>
      </Card>

      {/* Workstation Preferences */}
      {settings && (
        <Card>
          <CardHeader>
            <CardTitle>Workstation Display &amp; Interaction</CardTitle>
            <CardDescription>
              Preferences persist across the active TraceGraph session.
            </CardDescription>
          </CardHeader>
          <CardContent className="divide-y divide-white/[0.08]">
            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-sm font-medium text-[#F4F6FA]">Reduce Motion Override</div>
                <div className="text-xs text-[#8B94A7]">
                  Disables view transitions and Ghost Node animations alongside OS{" "}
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
                <div className="text-sm font-medium text-[#F4F6FA]">
                  Show Benign Baseline by Default
                </div>
                <div className="text-xs text-[#8B94A7]">
                  Includes background baseline filesystem and OS telemetry when opening Timeline.
                </div>
              </div>
              <Switch
                aria-label="Show Benign Baseline by Default"
                data-testid="setting-benign-baseline-switch"
                checked={settings.showBenignBaseline}
                onCheckedChange={(checked) =>
                  void updateSettings({ showBenignBaseline: checked })
                }
              />
            </div>

            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-sm font-medium text-[#F4F6FA]">
                  Auto-Open Inspector on Selection
                </div>
                <div className="text-xs text-[#8B94A7]">
                  Automatically expands the provenance Inspector when clicking an event or node.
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

      {/* About TraceGraph by CaspCore */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2.5">
            <CaspCoreMark size={22} />
            <span>
              About TraceGraph{" "}
              <span className="font-normal text-[#8B94A7]">by CaspCore</span>
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
          <div className="rounded-[8px] border border-white/[0.09] bg-[#050608] p-3.5">
            <div className="text-[#8B94A7]">Division &amp; Build</div>
            <div className="mt-0.5 font-forensic text-[#F4F6FA]">
              TraceGraph by CaspCore v0.1.0
            </div>
          </div>
          <div className="rounded-[8px] border border-white/[0.09] bg-[#050608] p-3.5">
            <div className="text-[#8B94A7]">Analysis Engine &amp; License</div>
            <div className="mt-0.5 font-forensic text-[#F4F6FA]">
              Dissect + FastAPI Sidecar · Apache-2.0
            </div>
          </div>
          <div className="rounded-[8px] border border-white/[0.09] bg-[#050608] p-3.5 sm:col-span-2">
            <div className="text-[#8B94A7]">Enforced Forensic Honesty Rules</div>
            <div className="mt-1 text-[#F4F6FA]">
              1) Reconstructed nodes/events/findings always show an{" "}
              <span className="text-[#F59E0B]">Inference</span> badge · 2) ShimCache &amp; Amcache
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
