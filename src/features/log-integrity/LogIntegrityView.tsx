import { AlertOctagon, CheckCircle2, ShieldAlert, User } from "lucide-react";
import { UtcTimestamp } from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";

export function LogIntegrityView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const logIntegrity = useTraceStore((s) => s.logIntegrity);
  const inspectorTarget = useTraceStore((s) => s.inspectorTarget);
  const inspectTarget = useTraceStore((s) => s.inspectTarget);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];
  const selectedGapId = inspectorTarget?.type === "gap" ? inspectorTarget.item.id : null;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <Badge variant="accent">Screen 5</Badge>
            <span className="font-forensic text-xs text-[#8A91A3]">
              {activeCase?.hostName ?? "WIN-LAB01"} · EVTX &amp; $UsnJrnl Continuity
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
          >
            Log Integrity
          </h2>
          <p className="mt-1 text-sm text-[#8A91A3]">
            Per-channel <span className="font-forensic">EventRecordID</span> sequence heatmap, audit
            clear events (1102 / 104), and USN change-journal reset detection.
          </p>
        </div>
      </div>

      {!logIntegrity || logIntegrity.channels.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-[#8A91A3]">
            No EVTX channels collected for {activeCase?.name ?? "this case"}.
          </CardContent>
        </Card>
      ) : (
        <>
          {/* USN Journal Reset Banner */}
          <Card
            data-testid="usn-integrity-card"
            className={cn(
              logIntegrity.usnResetDetected
                ? "border-[#FF4D5E]/60 bg-[#FF4D5E]/5"
                : "border-[#2ECC8F]/40",
            )}
          >
            <CardContent className="flex flex-wrap items-center justify-between gap-4 p-4">
              <div className="flex items-start gap-3">
                {logIntegrity.usnResetDetected ? (
                  <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-[#FF4D5E]" />
                ) : (
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-[#2ECC8F]" />
                )}
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-[#E6E8EE]">
                      {logIntegrity.usnResetDetected
                        ? "$UsnJrnl Reset Anomaly Detected"
                        : "$UsnJrnl Continuity Verified"}
                    </span>
                    <Badge variant={logIntegrity.usnResetDetected ? "tamper" : "verified"}>
                      {logIntegrity.usnResetDetected ? "Journal Reset" : "Intact"}
                    </Badge>
                  </div>
                  <p className="mt-1 text-xs text-[#8A91A3]">
                    Earliest surviving USN record:{" "}
                    <UtcTimestamp iso={logIntegrity.usnFirstRecordAt} /> · Expected volume baseline:{" "}
                    <UtcTimestamp iso={logIntegrity.usnExpectedEarliestAt} />
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Per-Channel EventRecordID Gap Heatmap */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle>EventRecordID Sequence Heatmap</CardTitle>
                  <CardDescription>
                    Each cell represents 10 contiguous EventRecordIDs across Windows EVTX channels.
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#8A91A3]">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-3 w-3 rounded-sm bg-[#2ECC8F]/45 border border-[#2ECC8F]/60" />
                    Present
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-[#FF4D5E]">
                    <span className="h-3 w-3 rounded-sm border border-dashed border-[#FF4D5E] bg-[#FF4D5E]/25" />
                    Record Gap
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-[#FF4D5E]">
                    <span className="h-3 w-3 rounded-sm bg-[#FF4D5E] shadow-[0_0_8px_rgba(255,77,94,0.45)]" />
                    Cleared (1102 / 104)
                  </span>
                </div>
              </div>
            </CardHeader>

            <CardContent className="flex flex-col gap-4">
              {logIntegrity.channels.map((ch) => (
                <div
                  key={ch.channel}
                  data-testid={`channel-heatmap-${ch.channel}`}
                  className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3"
                >
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-forensic text-xs font-semibold text-[#E6E8EE]">
                        {ch.channel}
                      </span>
                      <Badge variant={ch.integrityStatus === "tampered" ? "tamper" : "verified"}>
                        {ch.integrityStatus === "tampered"
                          ? `${ch.missingRecords} missing records`
                          : "Intact"}
                      </Badge>
                    </div>
                    <span className="font-forensic text-[11px] text-[#8A91A3]">
                      {ch.observedRecords} / {ch.totalExpectedRecords} records observed
                    </span>
                  </div>

                  <div className="grid grid-cols-12 gap-1 sm:grid-cols-[repeat(24,minmax(0,1fr))]">
                    {ch.buckets.map((bucket) => (
                      <Tooltip key={bucket.bucketIndex}>
                        <TooltipTrigger asChild>
                          <div
                            data-testid={`heatmap-cell-${ch.channel}-${bucket.bucketIndex}`}
                            className={cn(
                              "h-6 rounded-[4px] border transition-transform duration-150 hover:scale-105",
                              bucket.status === "present" && "border-[#2ECC8F]/35 bg-[#2ECC8F]/25",
                              bucket.status === "gap" &&
                                "border-dashed border-[#FF4D5E] bg-[#FF4D5E]/30",
                              bucket.status === "cleared" &&
                                "border-[#FF4D5E] bg-[#FF4D5E]/80 shadow-[0_0_10px_rgba(255,77,94,0.4)]",
                            )}
                          />
                        </TooltipTrigger>
                        <TooltipContent className="font-forensic text-[11px]">
                          {ch.channel} IDs {bucket.startRecordId}–{bucket.endRecordId} ·{" "}
                          {bucket.status === "present"
                            ? "Continuous"
                            : `${bucket.missingCount} missing (${bucket.status})`}
                        </TooltipContent>
                      </Tooltip>
                    ))}
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>

          {/* Detected Clear Events & Gaps List */}
          <Card>
            <CardHeader>
              <CardTitle>
                Detected Log Clear Events &amp; Sequence Gaps ({logIntegrity.gaps.length})
              </CardTitle>
              <CardDescription>
                Click any gap entry to inspect provenance and recovery correlation in the right
                Inspector.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {logIntegrity.gaps.length === 0 ? (
                <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-4 text-xs text-[#2ECC8F]">
                  No EventRecordID discontinuities or 1102/104 clear events detected.
                </div>
              ) : (
                <div className="flex flex-col gap-3">
                  {logIntegrity.gaps.map((gap) => {
                    const isSelected = selectedGapId === gap.id;
                    return (
                      <div
                        key={gap.id}
                        data-testid={`log-gap-row-${gap.id}`}
                        className={cn(
                          "flex flex-wrap items-center justify-between gap-3 rounded-[10px] border p-4 transition-colors duration-150",
                          isSelected
                            ? "border-[#7C5CFF] bg-[#7C5CFF]/10"
                            : "border-[#FF4D5E]/45 bg-[#FF4D5E]/5",
                        )}
                      >
                        <div className="flex flex-col gap-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <AlertOctagon className="h-4 w-4 text-[#FF4D5E]" />
                            <span className="font-forensic text-sm font-semibold text-[#E6E8EE]">
                              {gap.channel}
                            </span>
                            {gap.clearEventId && (
                              <Badge variant="tamper">Event ID {gap.clearEventId}</Badge>
                            )}
                            <Badge variant="tamper" className="font-forensic">
                              RecordID {gap.startRecordId} → {gap.endRecordId} ({gap.missingCount}{" "}
                              missing)
                            </Badge>
                          </div>
                          <p className="text-xs text-[#E6E8EE]/90">{gap.note}</p>
                          <div className="flex flex-wrap items-center gap-4 text-[11px] text-[#8A91A3]">
                            {gap.clearedByUser && (
                              <span className="inline-flex items-center gap-1 font-forensic">
                                <User className="h-3 w-3" />
                                {gap.clearedByUser}
                              </span>
                            )}
                            <span>
                              Window: <UtcTimestamp iso={gap.timeWindow.start} /> →{" "}
                              <UtcTimestamp iso={gap.timeWindow.end} includeDate={false} />
                            </span>
                          </div>
                        </div>

                        <Button
                          size="sm"
                          variant="tamper"
                          data-testid={`inspect-gap-${gap.id}`}
                          onClick={() => inspectTarget({ type: "gap", item: gap })}
                        >
                          Inspect Gap
                        </Button>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
