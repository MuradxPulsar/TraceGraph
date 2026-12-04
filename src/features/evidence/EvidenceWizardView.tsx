import {
  AlertTriangle,
  CheckCircle2,
  FileArchive,
  HardDrive,
  Hash,
  Laptop,
  ShieldAlert,
  UploadCloud,
  XCircle,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { apiClient } from "@/api/client";
import { CaspCoreLoadingOverlay } from "@/components/shared/CaspCoreLoadingOverlay";
import { UtcTimestamp } from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PRESENCE_EVIDENCE_NOTE } from "@/lib/honesty";
import { cn, formatBytes, truncateHash } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type {
  ArtifactDetection,
  Evidence,
  IngestProgressEvent,
  LocalSystemDisk,
} from "@/types/forensics";

interface SamplePreset {
  id: string;
  filename: string;
  sizeBytes: number;
  imageType: Evidence["imageType"];
  sha256: string;
  artifacts: ArtifactDetection[];
}

const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: "preset-triage-vhdx",
    filename: "WIN-LAB01_LiveResponse_20261130.vhdx",
    sizeBytes: 3_489_660_928,
    imageType: "VHDX",
    sha256: "9c1185a5c5e9fc54612808977ee8f548b2258d31b89401f7f023c6c0a12d84f1",
    artifacts: [
      {
        artifact: "MFT",
        status: "tampered",
        recordCount: 284120,
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
        note: "$SI/$FN creation timestamp mismatch on svchost_update.exe.",
      },
      {
        artifact: "$UsnJrnl",
        status: "tampered",
        recordCount: 41920,
        sha256: "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
        note: "USN journal reset suspected; FILE_DELETE captured prior to reset.",
      },
      {
        artifact: "Prefetch",
        status: "found",
        recordCount: 184,
        sha256: "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
        note: "MIMIKATZ.EXE-A1B2C3D4.pf and SVCHOST_UPDATE.EXE-9F2011AA.pf found.",
      },
      {
        artifact: "Amcache",
        status: "found",
        recordCount: 942,
        sha256: "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
        note: `SHA-1 inventory entry recorded — ${PRESENCE_EVIDENCE_NOTE}.`,
        presenceOnly: true,
      },
      {
        artifact: "ShimCache",
        status: "found",
        recordCount: 615,
        sha256: "2c624232cdd221771294dfbb310aca000a0df6ac8b66b696d90ef06fdefb64a3",
        note: `AppCompatCache entry recorded — ${PRESENCE_EVIDENCE_NOTE}.`,
        presenceOnly: true,
      },
      {
        artifact: "SRUM",
        status: "found",
        recordCount: 3120,
        sha256: "19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7",
        note: "Hourly network usage buckets intact (03:00–04:00 UTC spike).",
      },
      {
        artifact: "EVTX",
        status: "tampered",
        recordCount: 14210,
        sha256: "4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5",
        note: "Security.evtx Event ID 1102 log clear + gap 1042 -> 1058.",
      },
      {
        artifact: "BAM",
        status: "missing",
        recordCount: 0,
        note: "BAM registry hive key absent from collection.",
      },
    ],
  },
  {
    id: "preset-e01-image",
    filename: "WIN-WS05_Disk0_Acquire.E01",
    sizeBytes: 6_442_450_944,
    imageType: "E01",
    sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    artifacts: [
      { artifact: "MFT", status: "found", recordCount: 312400, note: "$MFT parsed cleanly." },
      {
        artifact: "$UsnJrnl",
        status: "found",
        recordCount: 54800,
        note: "USN sequence continuous.",
      },
      {
        artifact: "Prefetch",
        status: "found",
        recordCount: 210,
        note: "Prefetch directory intact.",
      },
      {
        artifact: "Amcache",
        status: "found",
        recordCount: 1104,
        note: `Amcache.hve parsed — ${PRESENCE_EVIDENCE_NOTE}.`,
        presenceOnly: true,
      },
      {
        artifact: "ShimCache",
        status: "found",
        recordCount: 740,
        note: `AppCompatCache parsed — ${PRESENCE_EVIDENCE_NOTE}.`,
        presenceOnly: true,
      },
      {
        artifact: "SRUM",
        status: "missing",
        recordCount: 0,
        note: "SRUDB.dat not included in image.",
      },
      { artifact: "EVTX", status: "found", recordCount: 18420, note: "EventRecordIDs continuous." },
      { artifact: "BAM", status: "found", recordCount: 88, note: "BAM execution keys present." },
    ],
  },
];

function deterministicMockHash(filename: string, sizeBytes: number): string {
  let h1 = 0x811c9dc5;
  let h2 = 0xdeadbeef;
  const seed = `${filename}:${sizeBytes}`;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`.repeat(4);
}

function buildGenericMockArtifacts(filename: string): ArtifactDetection[] {
  const isRaw = filename.toLowerCase().endsWith(".raw");
  return [
    { artifact: "MFT", status: "found", recordCount: 215000, note: "$MFT table parsed." },
    { artifact: "$UsnJrnl", status: "found", recordCount: 33400, note: "Change journal parsed." },
    { artifact: "Prefetch", status: "found", recordCount: 152, note: "Prefetch files indexed." },
    {
      artifact: "Amcache",
      status: "found",
      recordCount: 810,
      note: `Amcache entries extracted — ${PRESENCE_EVIDENCE_NOTE}.`,
      presenceOnly: true,
    },
    {
      artifact: "ShimCache",
      status: "found",
      recordCount: 520,
      note: `ShimCache entries extracted — ${PRESENCE_EVIDENCE_NOTE}.`,
      presenceOnly: true,
    },
    {
      artifact: "SRUM",
      status: isRaw ? "missing" : "found",
      recordCount: isRaw ? 0 : 2100,
      note: isRaw ? "SRUDB.dat absent in raw partition capture." : "Hourly SRUM buckets indexed.",
    },
    { artifact: "EVTX", status: "found", recordCount: 9840, note: "EVTX channels extracted." },
    { artifact: "BAM", status: "missing", recordCount: 0, note: "BAM key not collected." },
  ];
}

function inferImageType(filename: string): Evidence["imageType"] {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".e01") || lower.endsWith(".ex01")) return "E01";
  if (lower.endsWith(".vhd") || lower.endsWith(".vhdx")) return "VHDX";
  if (lower.endsWith(".raw") || lower.endsWith(".dd") || lower.endsWith(".img")) return "RAW";
  return "Collection";
}

export function EvidenceWizardView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const evidence = useTraceStore((s) => s.evidence);
  const custodyLog = useTraceStore((s) => s.custodyLog);
  const dataMode = useTraceStore((s) => s.dataMode);
  const addEvidence = useTraceStore((s) => s.addEvidence);
  const createCase = useTraceStore((s) => s.createCase);
  const runRealIngest = useTraceStore((s) => s.runRealIngest);
  const cancelRealIngest = useTraceStore((s) => s.cancelRealIngest);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const [isDragging, setIsDragging] = useState(false);
  const [scanState, setScanState] = useState<"idle" | "hashing" | "complete">("idle");
  const [hashProgress, setHashProgress] = useState(0);
  const [stagedFile, setStagedFile] = useState<{
    filename: string;
    sizeBytes: number;
    imageType: Evidence["imageType"];
    sha256: string;
    artifacts: ArtifactDetection[];
  } | null>(null);
  const [attachedNotice, setAttachedNotice] = useState<string | null>(null);

  // Real-engine ingest state
  const [localDisks, setLocalDisks] = useState<LocalSystemDisk[]>([]);
  const [realImagePath, setRealImagePath] = useState("");
  const [realJob, setRealJob] = useState<IngestProgressEvent | null>(null);
  const [realIngesting, setRealIngesting] = useState(false);
  const [realError, setRealError] = useState<string | null>(null);

  useEffect(() => {
    if (dataMode !== "real") return;
    let active = true;
    void apiClient
      .listSystemDisks()
      .then((disks) => {
        if (active) setLocalDisks(disks);
      })
      .catch(() => {
        if (active) setLocalDisks([]);
      });
    return () => {
      active = false;
    };
  }, [dataMode]);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearInterval(timerRef.current);
      }
      abortRef.current?.abort();
    };
  }, []);

  // Listen for native Tauri drag-drop file paths when running inside Tauri desktop window
  useEffect(() => {
    if (dataMode !== "real") return;
    const win = globalThis as unknown as { __TAURI_INTERNALS__?: unknown };
    if (!win.__TAURI_INTERNALS__) return;
    let unlisten: (() => void) | undefined;
    void import("@tauri-apps/api/webview").then(async ({ getCurrentWebview }) => {
      try {
        unlisten = await getCurrentWebview().onDragDropEvent((event) => {
          if (event.payload.type === "drop" && event.payload.paths.length > 0) {
            setRealImagePath(event.payload.paths[0] ?? "");
          }
        });
      } catch {
        // Non-Tauri browser environment
      }
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, [dataMode]);

  const startIngestForPath = async (targetPath: string, diskForAutoCase?: LocalSystemDisk) => {
    if (!targetPath.trim() || realIngesting) return;
    setRealError(null);
    setRealIngesting(true);
    try {
      let targetCaseId = activeCase?.id;
      if (!targetCaseId) {
        const created = await createCase({
          name: diskForAutoCase
            ? `${diskForAutoCase.label} (${diskForAutoCase.hostName})`
            : "Local Forensic Triage",
          hostName: diskForAutoCase?.hostName ?? "LOCAL-HOST",
          osVersion: diskForAutoCase?.osVersion ?? "Windows",
          examiner: "Local Examiner",
          summary: `Read-only forensic triage of ${targetPath}`,
        });
        targetCaseId = created.id;
      }

      setRealJob({
        jobId: "",
        caseId: targetCaseId,
        status: "running",
        stage: "starting",
        progress: 1,
        message: "Starting read-only Dissect ingest...",
      });
      const controller = new AbortController();
      abortRef.current = controller;

      const finalEvent = await runRealIngest(
        targetCaseId,
        targetPath.trim(),
        (evt) => setRealJob(evt),
        controller.signal,
      );
      setRealJob(finalEvent);
      if (finalEvent.status === "failed") {
        setRealError(finalEvent.error ?? finalEvent.message);
      }
    } catch (err) {
      setRealError(err instanceof Error ? err.message : "Failed to ingest evidence");
    } finally {
      setRealIngesting(false);
    }
  };

  const handleStartRealIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    await startIngestForPath(realImagePath);
  };

  const handleScanLocalDisk = async (disk: LocalSystemDisk) => {
    setRealImagePath(disk.mountPath);
    await startIngestForPath(disk.mountPath, disk);
  };

  const handleCancelRealIngest = async () => {
    if (realJob?.jobId) {
      await cancelRealIngest(realJob.jobId).catch(() => {});
    }
    abortRef.current?.abort();
    setRealIngesting(false);
  };

  const startMockIngestion = (candidate: {
    filename: string;
    sizeBytes: number;
    imageType: Evidence["imageType"];
    sha256: string;
    artifacts: ArtifactDetection[];
  }) => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
    }
    setAttachedNotice(null);
    setStagedFile(candidate);
    setScanState("hashing");
    setHashProgress(15);

    let pct = 15;
    timerRef.current = window.setInterval(() => {
      pct = Math.min(100, pct + 25);
      setHashProgress(pct);
      if (pct >= 100) {
        if (timerRef.current !== null) {
          window.clearInterval(timerRef.current);
          timerRef.current = null;
        }
        setScanState("complete");
      }
    }, 60);
  };

  const handleFilesSelected = (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    startMockIngestion({
      filename: file.name,
      sizeBytes: file.size || 1_073_741_824,
      imageType: inferImageType(file.name),
      sha256: deterministicMockHash(file.name, file.size || 1_073_741_824),
      artifacts: buildGenericMockArtifacts(file.name),
    });
  };

  const handleAttachToCase = async () => {
    if (!activeCase || !stagedFile || scanState !== "complete") return;
    await addEvidence(activeCase.id, {
      filename: stagedFile.filename,
      sizeBytes: stagedFile.sizeBytes,
      sha256: stagedFile.sha256,
      imageType: stagedFile.imageType,
      detectedArtifacts: stagedFile.artifacts,
    });
    setAttachedNotice(`Attached ${stagedFile.filename} to ${activeCase.name}`);
  };

  const displayedArtifacts = stagedFile?.artifacts ?? evidence[0]?.detectedArtifacts ?? [];

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <CaspCoreLoadingOverlay
        visible={realIngesting || scanState === "hashing"}
        label={
          realIngesting
            ? (realJob?.message ?? "Disk və sübutlar skan edilir...")
            : "SHA-256 hesablanır..."
        }
        sublabel={
          realIngesting
            ? "Read-only Dissect forensic ingestion"
            : "Computing Chain of Custody cryptographic digest"
        }
        progress={realIngesting ? realJob?.progress : hashProgress}
        action={
          realIngesting ? (
            <Button
              type="button"
              size="sm"
              variant="tamper"
              data-testid="overlay-cancel-ingest-btn"
              onClick={() => void handleCancelRealIngest()}
            >
              Dayandır
            </Button>
          ) : undefined
        }
      />
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <span className="font-forensic text-xs text-[#8B94A7]">
              Target Case: {activeCase?.hostName ?? "—"}
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#F4F6FA]"
          >
            Evidence Wizard
          </h2>
          <p className="mt-1 text-sm text-[#8B94A7]">
            Inspect your local system disk read-only or attach an offline forensic image (E01, VHDX,
            VHD, RAW) with SHA-256 chain-of-custody verification.
          </p>
        </div>
      </div>

      {/* Local System Disks (Your System shown first) + Forensic Image Ingest */}
      {dataMode === "real" ? (
        <div className="flex flex-col gap-5">
          {localDisks.length > 0 && (
            <Card data-testid="local-system-disks-card">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Laptop className="h-4 w-4 text-[#2388F5]" />
                  Local System Disks
                </CardTitle>
                <CardDescription>
                  Mounted volumes detected on this host. Your active OS disk appears first and is
                  always inspected strictly read-only.
                </CardDescription>
              </CardHeader>
              <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {localDisks.map((disk) => {
                  const usedPct =
                    disk.totalBytes > 0
                      ? Math.min(100, Math.round((disk.usedBytes / disk.totalBytes) * 100))
                      : 0;
                  return (
                    <div
                      key={disk.id}
                      data-testid={disk.isCurrentSystem ? "your-system-disk-card" : `disk-${disk.id}`}
                      className={cn(
                        "flex flex-col justify-between gap-3 rounded-[10px] border p-4 transition-colors duration-150",
                        disk.isCurrentSystem
                          ? "border-[#2388F5]/55 bg-[#0C1320]/90"
                          : "border-white/[0.09] bg-[#050608]",
                      )}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-[#F4F6FA]">
                              {disk.label}
                            </span>
                            {disk.isCurrentSystem && (
                              <Badge variant="verified" data-testid="your-system-badge">
                                Your System
                              </Badge>
                            )}
                          </div>
                          <div className="mt-1 font-forensic text-xs text-[#8B94A7]">
                            {disk.mountPath} · {disk.hostName} · {disk.osVersion}
                          </div>
                        </div>
                        <HardDrive
                          className={cn(
                            "h-5 w-5 shrink-0",
                            disk.isCurrentSystem ? "text-[#3B9EFF]" : "text-[#8B94A7]",
                          )}
                        />
                      </div>

                      <div>
                        <div className="mb-1.5 flex items-center justify-between font-forensic text-[11px] text-[#8B94A7]">
                          <span>
                            {formatBytes(disk.usedBytes)} / {formatBytes(disk.totalBytes)}
                          </span>
                          <span>{usedPct}% used</span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
                          <div
                            className={cn(
                              "h-full rounded-full",
                              disk.isCurrentSystem ? "bg-[#2388F5]" : "bg-[#8B94A7]",
                            )}
                            style={{ width: `${usedPct}%` }}
                          />
                        </div>
                      </div>

                      <div className="flex justify-end">
                        <Button
                          type="button"
                          size="sm"
                          variant={disk.isCurrentSystem ? "default" : "secondary"}
                          data-testid={
                            disk.isCurrentSystem ? "scan-your-system-btn" : `scan-${disk.id}-btn`
                          }
                          disabled={realIngesting}
                          onClick={() => void handleScanLocalDisk(disk)}
                        >
                          {disk.isCurrentSystem ? "Scan Your System" : `Scan ${disk.mountPath}`}
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </CardContent>
            </Card>
          )}

          <Card data-testid="real-ingest-card">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <HardDrive className="h-4 w-4 text-[#00FFAA]" />
              Ingest Real Forensic Image (Read-Only · Dissect)
            </CardTitle>
            <CardDescription>
              Provide a local <span className="font-forensic">*.E01</span>,{" "}
              <span className="font-forensic">*.vhdx</span>, or{" "}
              <span className="font-forensic">*.raw</span> path (or drop a file onto the window).
              Evidence is opened strictly read-only and SHA-256 logged.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <form
              onSubmit={(e) => void handleStartRealIngest(e)}
              className="flex flex-wrap items-center gap-2"
            >
              <input
                type="text"
                required
                data-testid="real-image-path-input"
                value={realImagePath}
                onChange={(e) => setRealImagePath(e.target.value)}
                placeholder="C:\LabImages\win11-lab.vhdx"
                className="h-9 min-w-[280px] flex-1 rounded-[8px] border border-white/[0.09] bg-[#050608] px-3 font-forensic text-xs text-[#F4F6FA] placeholder:text-[#8B94A7] focus:border-[#2388F5] focus:outline-none"
              />
              {!realIngesting ? (
                <Button
                  type="submit"
                  size="sm"
                  data-testid="start-real-ingest-btn"
                  disabled={!activeCase}
                >
                  Start Read-Only Ingest
                </Button>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  variant="tamper"
                  data-testid="cancel-real-ingest-btn"
                  onClick={() => void handleCancelRealIngest()}
                >
                  Cancel Ingest
                </Button>
              )}
            </form>

            {realJob && (
              <div
                data-testid="real-ingest-progress"
                className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-[#F4F6FA]">{realJob.message}</span>
                  <span className="font-forensic text-[#3B9EFF]">
                    {realJob.status.toUpperCase()} · {realJob.progress}%
                  </span>
                </div>
                <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-[#111621]">
                  <div
                    className={cn(
                      "h-full transition-all duration-150",
                      realJob.status === "completed"
                        ? "bg-[#00FFAA]"
                        : realJob.status === "failed" || realJob.status === "cancelled"
                          ? "bg-[#F59E0B]"
                          : "bg-[#2388F5]",
                    )}
                    style={{ width: `${realJob.progress}%` }}
                  />
                </div>
                {realJob.sha256 && (
                  <div className="mt-2 font-forensic text-[11px] text-[#8B94A7]">
                    SHA-256: {realJob.sha256}
                  </div>
                )}
              </div>
            )}

            {realError && (
              <div
                role="alert"
                data-testid="real-ingest-error"
                className="rounded-[8px] border border-[#F59E0B]/50 bg-[#F59E0B]/10 px-3 py-2 text-xs text-[#F59E0B]"
              >
                {realError}
              </div>
            )}
          </CardContent>
        </Card>
        </div>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UploadCloud className="h-4 w-4 text-[#2388F5]" />
              Acquire / Stage Forensic Image
            </CardTitle>
            <CardDescription>
              Supports simulated <span className="font-forensic">*.E01</span>,{" "}
              <span className="font-forensic">*.vhdx</span>,{" "}
              <span className="font-forensic">*.raw</span>, or live-response artifact bundles.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div
              role="button"
              tabIndex={0}
              data-testid="evidence-dropzone"
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragging(false);
                handleFilesSelected(e.dataTransfer.files);
              }}
              className={cn(
                "flex cursor-pointer flex-col items-center justify-center gap-2 rounded-[10px] border-2 border-dashed p-8 text-center transition-all duration-150",
                isDragging
                  ? "border-[#2388F5] bg-[#2388F5]/10"
                  : "border-white/[0.09] bg-[#050608] hover:border-[#2388F5]/60 hover:bg-[#111621]/50",
              )}
            >
              <HardDrive className="h-8 w-8 text-[#2388F5]" />
              <div className="text-sm font-medium text-[#F4F6FA]">
                Drag and drop forensic image here, or click to browse
              </div>
              <div className="text-xs text-[#8B94A7]">
                Simulated client-side SHA-256 verification · No files leave your workstation
              </div>
              <input
                ref={fileInputRef}
                type="file"
                data-testid="evidence-file-input"
                className="hidden"
                accept=".e01,.ex01,.vhd,.vhdx,.raw,.dd,.img,.zip"
                onChange={(e) => handleFilesSelected(e.target.files)}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-[#8B94A7]">Or load a simulated lab collection:</span>
              <div className="flex flex-wrap gap-2">
                {SAMPLE_PRESETS.map((preset) => (
                  <Button
                    key={preset.id}
                    type="button"
                    size="sm"
                    variant="secondary"
                    data-testid={`load-preset-${preset.id}`}
                    onClick={() => startMockIngestion(preset)}
                  >
                    <FileArchive className="h-3.5 w-3.5 text-[#2388F5]" />
                    {preset.filename}
                  </Button>
                ))}
              </div>
            </div>

            {/* Hashing Progress Bar */}
            {stagedFile && (
              <div
                data-testid="hash-progress-panel"
                className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Hash className="h-4 w-4 text-[#3B9EFF]" />
                    <span className="font-forensic text-xs font-medium text-[#F4F6FA]">
                      {stagedFile.filename}
                    </span>
                    <Badge variant="neutral">{stagedFile.imageType}</Badge>
                    <span className="font-forensic text-xs text-[#8B94A7]">
                      {formatBytes(stagedFile.sizeBytes)}
                    </span>
                  </div>
                  <span
                    data-testid="hash-progress-pct"
                    className="font-forensic text-xs text-[#3B9EFF]"
                  >
                    {scanState === "complete"
                      ? "SHA-256 Verified (100%)"
                      : `Hashing… ${hashProgress}%`}
                  </span>
                </div>

                <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-[#111621]">
                  <div
                    className={cn(
                      "h-full transition-all duration-150",
                      scanState === "complete" ? "bg-[#00FFAA]" : "bg-[#2388F5]",
                    )}
                    style={{ width: `${hashProgress}%` }}
                  />
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <span
                    data-testid="computed-sha256"
                    className="font-forensic text-[11px] text-[#8B94A7]"
                  >
                    SHA-256: {scanState === "complete" ? stagedFile.sha256 : "Calculating digest…"}
                  </span>

                  <Button
                    type="button"
                    size="sm"
                    data-testid="attach-evidence-btn"
                    disabled={scanState !== "complete"}
                    onClick={() => void handleAttachToCase()}
                  >
                    Attach Collection to Case
                  </Button>
                </div>

                {attachedNotice && (
                  <div
                    data-testid="evidence-attached-notice"
                    className="mt-2 flex items-center gap-1.5 text-xs text-[#00FFAA]"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {attachedNotice}
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* 8-Artifact Detection Matrix */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Detected Forensic Artifacts (8-Source Matrix)</CardTitle>
              <CardDescription>
                {stagedFile
                  ? `Previewing scan results for ${stagedFile.filename}`
                  : `Showing primary collection attached to ${activeCase?.name ?? "Active Case"}`}
              </CardDescription>
            </div>
            <Badge variant="amber">
              <AlertTriangle className="h-3 w-3" />
              ShimCache / Amcache = {PRESENCE_EVIDENCE_NOTE}
            </Badge>
          </div>
        </CardHeader>

        <CardContent>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {displayedArtifacts.map((item) => (
              <div
                key={item.artifact}
                data-testid={`artifact-row-${item.artifact}`}
                className={cn(
                  "flex flex-col justify-between gap-2 rounded-[10px] border p-3 transition-colors duration-150",
                  item.status === "tampered"
                    ? "border-[#F59E0B]/50 bg-[#F59E0B]/5"
                    : "border-white/[0.09] bg-[#050608]",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-forensic text-sm font-semibold text-[#F4F6FA]">
                      {item.artifact}
                    </span>
                    {item.presenceOnly && (
                      <Badge variant="amber" data-testid={`presence-badge-${item.artifact}`}>
                        {PRESENCE_EVIDENCE_NOTE}
                      </Badge>
                    )}
                  </div>

                  {item.status === "found" && (
                    <Badge variant="verified">
                      <CheckCircle2 className="h-3 w-3" />
                      Found
                    </Badge>
                  )}
                  {item.status === "tampered" && (
                    <Badge variant="tamper">
                      <ShieldAlert className="h-3 w-3" />
                      Tampered
                    </Badge>
                  )}
                  {item.status === "missing" && (
                    <Badge variant="neutral">
                      <XCircle className="h-3 w-3" />
                      Missing
                    </Badge>
                  )}
                </div>

                <p className="text-xs leading-relaxed text-[#8B94A7]">{item.note}</p>

                <div className="flex items-center justify-between font-forensic text-[11px] text-[#8B94A7]">
                  <span>Records: {item.recordCount.toLocaleString()}</span>
                  {item.sha256 && <span>SHA-256: {truncateHash(item.sha256, 8, 6)}</span>}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Case Evidence Inventory */}
      <Card>
        <CardHeader>
          <CardTitle>Attached Evidence Collections ({evidence.length})</CardTitle>
          <CardDescription>
            Verified images and collections linked to {activeCase?.name ?? "active case"}.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {evidence.length === 0 ? (
            <p className="text-xs text-[#8B94A7]">
              No evidence attached yet. Stage a sample collection above to populate this case.
            </p>
          ) : (
            <div className="divide-y divide-white/[0.08] rounded-[10px] border border-white/[0.09] bg-[#050608]">
              {evidence.map((ev) => (
                <div
                  key={ev.id}
                  data-testid={`attached-evidence-${ev.id}`}
                  className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 text-xs"
                >
                  <div className="flex flex-col gap-0.5">
                    <div className="flex items-center gap-2">
                      <span className="font-forensic font-semibold text-[#F4F6FA]">
                        {ev.filename}
                      </span>
                      <Badge variant="neutral">{ev.imageType}</Badge>
                    </div>
                    <span className="font-forensic text-[11px] text-[#8B94A7]">
                      SHA-256: {ev.sha256}
                    </span>
                  </div>
                  <div className="flex flex-col items-end gap-0.5">
                    <span className="font-forensic text-[#F4F6FA]">
                      {formatBytes(ev.sizeBytes)}
                    </span>
                    <UtcTimestamp iso={ev.acquiredAt} className="text-[11px] text-[#8B94A7]" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Chain of Custody Log */}
      {custodyLog.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Chain-of-Custody Log ({custodyLog.length})</CardTitle>
            <CardDescription>Immutable read-only ingest and hashing audit trail.</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="divide-y divide-white/[0.08] rounded-[10px] border border-white/[0.09] bg-[#050608]">
              {custodyLog.map((entry) => (
                <div
                  key={entry.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <Badge variant="neutral" className="font-forensic">
                      {entry.what}
                    </Badge>
                    <span className="text-[#8B94A7]">{entry.who}</span>
                    {entry.sha256 && (
                      <span className="font-forensic text-[11px] text-[#3B9EFF]">
                        {truncateHash(entry.sha256, 10, 6)}
                      </span>
                    )}
                  </div>
                  <UtcTimestamp iso={entry.whenUtc} className="text-[11px] text-[#8B94A7]" />
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
