import { Pause, Play, RotateCcw, SkipBack, SkipForward } from "lucide-react";
import { useEffect, useState } from "react";
import {
  ArtifactSourcePill,
  ConfidenceBadge,
  InferenceBadge,
  PresenceEvidenceNotice,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Slider } from "@/components/ui/slider";
import { CytoscapeGraphCanvas } from "@/features/graph/CytoscapeGraphCanvas";
import { cn } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";

export function AttackReplayView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const graph = useTraceStore((s) => s.graph);
  const replaySteps = useTraceStore((s) => s.replaySteps);
  const inspectTarget = useTraceStore((s) => s.inspectTarget);
  const reduceMotion = useTraceStore((s) => s.settings?.reduceMotionOverride ?? false);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];

  const [stepIndex, setStepIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<0.5 | 1 | 2>(1);

  useEffect(() => {
    setStepIndex(0);
    setPlaying(false);
  }, [activeCaseId]);

  useEffect(() => {
    if (!playing || replaySteps.length <= 1) return;
    const intervalMs = Math.round(1800 / speed);
    const timer = window.setInterval(() => {
      setStepIndex((prev) => {
        if (prev + 1 >= replaySteps.length) {
          setPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [playing, speed, replaySteps.length]);

  const currentStep = replaySteps[stepIndex] ?? null;

  const syncInspectorToStep = (nextIdx: number) => {
    const step = replaySteps[nextIdx];
    if (!step) return;
    const targetNodeId = step.activeNodeIds[step.activeNodeIds.length - 1] ?? step.activeNodeIds[0];
    const node = graph.nodes.find((n) => n.id === targetNodeId);
    if (node) {
      inspectTarget({ type: "node", item: node });
    }
  };

  const handleSelectStep = (nextIdx: number) => {
    const clamped = Math.max(0, Math.min(replaySteps.length - 1, nextIdx));
    setStepIndex(clamped);
    syncInspectorToStep(clamped);
  };

  const isSrumStep =
    currentStep !== null && currentStep.sources.length === 1 && currentStep.sources[0] === "SRUM";

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <Badge variant="accent">Screen 7</Badge>
            <span className="font-forensic text-xs text-[#8A91A3]">
              {activeCase?.hostName ?? "WIN-LAB01"} · {replaySteps.length} sequence steps
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
          >
            Attack Replay
          </h2>
          <p className="mt-1 text-sm text-[#8A91A3]">
            Step through or scrub the reconstructed intrusion chain directly on the Ghost Graph.
          </p>
        </div>
      </div>

      {replaySteps.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-[#8A91A3]">
            No attack sequence detected for {activeCase?.name ?? "this case"}.
          </CardContent>
        </Card>
      ) : (
        <>
          {/* Transport & Scrub Controls */}
          <Card>
            <CardContent className="flex flex-col gap-4 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="replay-prev-btn"
                    aria-label="Previous step"
                    disabled={stepIndex === 0}
                    onClick={() => {
                      setPlaying(false);
                      handleSelectStep(stepIndex - 1);
                    }}
                  >
                    <SkipBack className="h-3.5 w-3.5" />
                  </Button>

                  <Button
                    size="sm"
                    data-testid="replay-play-pause-btn"
                    onClick={() => {
                      if (stepIndex >= replaySteps.length - 1) {
                        handleSelectStep(0);
                      }
                      setPlaying((p) => !p);
                    }}
                  >
                    {playing ? (
                      <>
                        <Pause className="h-3.5 w-3.5" />
                        Pause
                      </>
                    ) : (
                      <>
                        <Play className="h-3.5 w-3.5" />
                        Play
                      </>
                    )}
                  </Button>

                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="replay-next-btn"
                    aria-label="Next step"
                    disabled={stepIndex >= replaySteps.length - 1}
                    onClick={() => {
                      setPlaying(false);
                      handleSelectStep(stepIndex + 1);
                    }}
                  >
                    <SkipForward className="h-3.5 w-3.5" />
                  </Button>

                  <Button
                    size="sm"
                    variant="ghost"
                    data-testid="replay-reset-btn"
                    aria-label="Reset replay"
                    onClick={() => {
                      setPlaying(false);
                      handleSelectStep(0);
                    }}
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                  </Button>
                </div>

                <div className="flex items-center gap-1.5">
                  <span className="mr-1 text-xs text-[#8A91A3]">Speed:</span>
                  {([0.5, 1, 2] as const).map((s) => (
                    <button
                      key={s}
                      type="button"
                      data-testid={`replay-speed-${s}`}
                      onClick={() => setSpeed(s)}
                      className={cn(
                        "rounded-[8px] border px-2 py-1 font-forensic text-xs transition-colors duration-150",
                        speed === s
                          ? "border-[#7C5CFF]/60 bg-[#7C5CFF]/15 text-[#E6E8EE]"
                          : "border-[#1E2330] bg-[#0B0D12] text-[#8A91A3]",
                      )}
                    >
                      {s}×
                    </button>
                  ))}
                  <span
                    data-testid="replay-step-counter"
                    className="ml-3 font-forensic text-xs text-[#E6E8EE]"
                  >
                    Step {stepIndex + 1} / {replaySteps.length}
                  </span>
                </div>
              </div>

              <div className="px-1">
                <Slider
                  aria-label="Replay step scrubber"
                  data-testid="replay-scrubber"
                  min={0}
                  max={replaySteps.length - 1}
                  step={1}
                  value={[stepIndex]}
                  onValueChange={(vals) => {
                    setPlaying(false);
                    handleSelectStep(vals[0] ?? 0);
                  }}
                />
              </div>
            </CardContent>
          </Card>

          {/* Active Step Narrative + Live Graph Canvas */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <CytoscapeGraphCanvas
                nodes={graph.nodes}
                edges={graph.edges}
                activeReplayNodeIds={currentStep?.activeNodeIds}
                activeReplayEdgeIds={currentStep?.activeEdgeIds}
                reduceMotion={reduceMotion}
                onSelectNode={(node) => inspectTarget({ type: "node", item: node })}
                heightClassName="h-[380px]"
              />
            </div>

            {currentStep && (
              <Card
                data-testid="replay-active-step-card"
                className={cn(
                  "flex flex-col justify-between",
                  currentStep.isTamperStep && "border-[#FF4D5E]/50",
                )}
              >
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="accent">Step {currentStep.stepNumber}</Badge>
                      <InferenceBadge kind={currentStep.kind} />
                      <ConfidenceBadge confidence={currentStep.confidence} />
                    </div>
                    {currentStep.mitreId && (
                      <span className="font-forensic text-xs text-[#35C7E8]">
                        {currentStep.mitreId}
                      </span>
                    )}
                  </div>

                  <CardTitle className="mt-2">{currentStep.title}</CardTitle>
                  <CardDescription className="mt-1 leading-relaxed text-[#E6E8EE]/90">
                    {currentStep.narrative}
                  </CardDescription>
                </CardHeader>

                <CardContent className="flex flex-col gap-3">
                  <div className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] p-2.5">
                    <div className="mb-1 text-[10px] uppercase tracking-wider text-[#8A91A3]">
                      {isSrumStep ? "SRUM Hourly Window" : "Event Time (UTC)"}
                    </div>
                    {isSrumStep ? (
                      <SrumWindowBadge
                        window={{
                          start: "2026-11-30T03:00:00.000Z",
                          end: "2026-11-30T04:00:00.000Z",
                        }}
                        includeDate
                      />
                    ) : (
                      <UtcTimestamp iso={currentStep.timestamp} />
                    )}
                  </div>

                  <PresenceEvidenceNotice sources={currentStep.sources} />

                  <div className="flex flex-wrap gap-1.5">
                    {currentStep.sources.map((src) => (
                      <ArtifactSourcePill key={src} source={src} />
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}
          </div>

          {/* Clickable Step Sequence List */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">Reconstructed Attack Sequence</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
                {replaySteps.map((step, idx) => {
                  const isCurrent = idx === stepIndex;
                  const isSrum = step.sources.length === 1 && step.sources[0] === "SRUM";
                  return (
                    <button
                      key={step.stepNumber}
                      type="button"
                      data-testid={`replay-step-btn-${step.stepNumber}`}
                      onClick={() => {
                        setPlaying(false);
                        handleSelectStep(idx);
                      }}
                      className={cn(
                        "flex flex-col gap-1.5 rounded-[10px] border p-3 text-left transition-all duration-150",
                        isCurrent
                          ? "border-[#7C5CFF] bg-[#7C5CFF]/15 shadow-[0_0_14px_rgba(124,92,255,0.22)]"
                          : "border-[#1E2330] bg-[#0B0D12] hover:border-[#2C3347]",
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-forensic text-xs font-semibold text-[#7C5CFF]">
                          #{step.stepNumber}
                        </span>
                        <InferenceBadge kind={step.kind} />
                        {isSrum ? (
                          <SrumWindowBadge
                            window={{
                              start: "2026-11-30T03:00:00.000Z",
                              end: "2026-11-30T04:00:00.000Z",
                            }}
                          />
                        ) : (
                          <UtcTimestamp
                            iso={step.timestamp}
                            includeDate={false}
                            className="text-[11px] text-[#8A91A3]"
                          />
                        )}
                      </div>
                      <div className="text-xs font-medium text-[#E6E8EE]">{step.title}</div>
                    </button>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
