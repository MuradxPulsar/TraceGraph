import type {
  AppSettings,
  ArtifactDetection,
  ArtifactSource,
  AttackReplayStep,
  Case,
  Evidence,
  Finding,
  GraphData,
  GraphEdge,
  GraphNode,
  LogChannelSummary,
  LogGap,
  LogIntegrityData,
  ReportData,
  Rule,
  TimelineEvent,
} from "@/types/forensics";

/**
 * Deterministic seeded PRNG (Mulberry32) so mock telemetry and tests are reproducible.
 */
function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const DEMO_CASE_ID = "case-win-lab01";
const SECONDARY_CASE_ID = "case-win-ws04";

const DEMO_EVIDENCE_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SECONDARY_EVIDENCE_HASH = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4";

export const INITIAL_SETTINGS: AppSettings = {
  reduceMotionOverride: false,
  timelineDensity: "comfortable",
  defaultConfidenceFilter: "all",
  showBenignBaseline: true,
  autoOpenInspectorOnSelect: true,
};

export function createDemoCases(): Case[] {
  return [
    {
      id: DEMO_CASE_ID,
      name: "LAB-01 Credential Dump & Log Wipe",
      hostName: "WIN-LAB01",
      osVersion: "Windows 11 Enterprise 24H2 (Build 26100)",
      examiner: "A. Mercer (Lab IR)",
      createdAt: "2026-11-30T04:05:00.000Z",
      updatedAt: "2026-11-30T04:22:18.000Z",
      evidenceHash: DEMO_EVIDENCE_HASH,
      integrityStatus: "tampering-detected",
      summary:
        "Fictional lab intrusion scenario on WIN-LAB01 featuring Security EVTX clearing (1102), USN journal reset, $SI/$FN timestomping on svchost_update.exe, self-deleted mimikatz.exe execution reconstructed from Prefetch/Amcache/USN, and ~1.2 GB SRUM outbound transfer.",
      isDemo: true,
      stats: {
        totalEvents: 534,
        ghostNodes: 3,
        findingsCritical: 4,
        logGaps: 2,
      },
    },
    {
      id: SECONDARY_CASE_ID,
      name: "WS-04 Staging Baseline Check",
      hostName: "WIN-WS04",
      osVersion: "Windows 10 Pro 22H2 (Build 19045)",
      examiner: "A. Mercer (Lab IR)",
      createdAt: "2026-11-28T16:10:00.000Z",
      updatedAt: "2026-11-28T17:02:44.000Z",
      evidenceHash: SECONDARY_EVIDENCE_HASH,
      integrityStatus: "verified",
      summary:
        "Clean reference workstation collection with intact EVTX sequence numbers and consistent NTFS $SI/$FN metadata.",
      isDemo: false,
      stats: {
        totalEvents: 128,
        ghostNodes: 0,
        findingsCritical: 0,
        logGaps: 0,
      },
    },
  ];
}

export function createDemoEvidence(): Record<string, Evidence[]> {
  const demoArtifacts: ArtifactDetection[] = [
    {
      artifact: "MFT",
      status: "tampered",
      recordCount: 284120,
      sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      note: "$SI/$FN creation timestamp mismatch detected on svchost_update.exe; mimikatz.exe absent from active records.",
    },
    {
      artifact: "$UsnJrnl",
      status: "tampered",
      recordCount: 41920,
      sha256: "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
      note: "First USN record (03:17:02 UTC) is later than volume boot baseline — journal reset suspected; FILE_DELETE captured prior to reset.",
    },
    {
      artifact: "Prefetch",
      status: "found",
      recordCount: 184,
      sha256: "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
      note: "MIMIKATZ.EXE-A1B2C3D4.pf and SVCHOST_UPDATE.EXE-9F2011AA.pf recovered.",
    },
    {
      artifact: "Amcache",
      status: "found",
      recordCount: 942,
      sha256: "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
      note: "SHA-1 inventory entry for mimikatz.exe & svchost_update.exe — presence evidence, not proof of execution.",
      presenceOnly: true,
    },
    {
      artifact: "ShimCache",
      status: "found",
      recordCount: 615,
      sha256: "2c624232cdd221771294dfbb310aca000a0df6ac8b66b696d90ef06fdefb64a3",
      note: "AppCompatCache entry for svchost_update.exe — presence evidence, not proof of execution.",
      presenceOnly: true,
    },
    {
      artifact: "SRUM",
      status: "found",
      recordCount: 3120,
      sha256: "19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7",
      note: "Hourly network usage bucket 03:00–04:00 UTC records ~1.2 GB outbound for svchost_update.exe.",
    },
    {
      artifact: "EVTX",
      status: "tampered",
      recordCount: 14210,
      sha256: "4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5",
      note: "Security.evtx Event ID 1102 at 03:18:10 UTC; EventRecordID jump 1042 -> 1058.",
    },
    {
      artifact: "BAM",
      status: "missing",
      recordCount: 0,
      note: "Background Activity Moderator hive key cleared or unavailable in collection.",
    },
  ];

  const cleanArtifacts: ArtifactDetection[] = [
    {
      artifact: "MFT",
      status: "found",
      recordCount: 192400,
      note: "Consistent $SI/$FN timestamps.",
    },
    { artifact: "$UsnJrnl", status: "found", recordCount: 28110, note: "Continuous USN sequence." },
    {
      artifact: "Prefetch",
      status: "found",
      recordCount: 142,
      note: "Standard workstation binaries.",
    },
    {
      artifact: "Amcache",
      status: "found",
      recordCount: 710,
      note: "Inventory entries — presence evidence, not proof of execution.",
      presenceOnly: true,
    },
    {
      artifact: "ShimCache",
      status: "found",
      recordCount: 498,
      note: "AppCompatCache entries — presence evidence, not proof of execution.",
      presenceOnly: true,
    },
    {
      artifact: "SRUM",
      status: "found",
      recordCount: 1840,
      note: "Normal hourly traffic volumes.",
    },
    {
      artifact: "EVTX",
      status: "found",
      recordCount: 11205,
      note: "Continuous EventRecordID sequence.",
    },
    {
      artifact: "BAM",
      status: "found",
      recordCount: 64,
      note: "User execution timestamps intact.",
    },
  ];

  return {
    [DEMO_CASE_ID]: [
      {
        id: "ev-lab01-collection",
        caseId: DEMO_CASE_ID,
        filename: "WIN-LAB01_Triage_20261130.vhdx",
        sizeBytes: 4_831_838_208,
        sha256: DEMO_EVIDENCE_HASH,
        acquiredAt: "2026-11-30T04:02:11.000Z",
        imageType: "VHDX",
        detectedArtifacts: demoArtifacts,
      },
    ],
    [SECONDARY_CASE_ID]: [
      {
        id: "ev-ws04-collection",
        caseId: SECONDARY_CASE_ID,
        filename: "WIN-WS04_Baseline_20261128.E01",
        sizeBytes: 3_221_225_472,
        sha256: SECONDARY_EVIDENCE_HASH,
        acquiredAt: "2026-11-28T16:05:00.000Z",
        imageType: "E01",
        detectedArtifacts: cleanArtifacts,
      },
    ],
  };
}

function generateBenignEvents(caseId: string, count: number, seed: number): TimelineEvent[] {
  const rng = createSeededRng(seed);
  const lanes: Array<Exclude<ArtifactSource, "Correlated" | "BAM">> = [
    "MFT",
    "$UsnJrnl",
    "Prefetch",
    "Amcache",
    "ShimCache",
    "SRUM",
    "EVTX",
  ];
  const benignProcesses = [
    "explorer.exe",
    "svchost.exe",
    "SearchIndexer.exe",
    "MsMpEng.exe",
    "chrome.exe",
    "Code.exe",
    "RuntimeBroker.exe",
    "conhost.exe",
    "taskhostw.exe",
    "dllhost.exe",
  ];
  const benignPaths = [
    "C:\\Windows\\System32\\svchost.exe",
    "C:\\Windows\\explorer.exe",
    "C:\\Program Files\\Microsoft VS Code\\Code.exe",
    "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
    "C:\\Users\\analyst\\AppData\\Local\\Temp\\telemetry_cache.tmp",
    "C:\\Windows\\Prefetch\\CHROME.EXE-3B41C920.pf",
  ];

  // Window: 2026-11-30T01:00:00.000Z to 2026-11-30T04:00:00.000Z
  const baseEpoch = Date.parse("2026-11-30T01:00:00.000Z");
  const spanMs = 3 * 60 * 60 * 1000;
  const events: TimelineEvent[] = [];

  for (let i = 0; i < count; i++) {
    const lane = lanes[Math.floor(rng() * lanes.length)] ?? "EVTX";
    const proc = benignProcesses[Math.floor(rng() * benignProcesses.length)] ?? "svchost.exe";
    const path =
      benignPaths[Math.floor(rng() * benignPaths.length)] ?? "C:\\Windows\\System32\\svchost.exe";
    const offsetMs = Math.floor(rng() * spanMs);
    const tsDate = new Date(baseEpoch + offsetMs);
    const tsIso = tsDate.toISOString();

    if (lane === "SRUM") {
      // Honesty Rule: SRUM always reported in hourly window, never exact second
      const hourStart = new Date(
        Date.UTC(
          tsDate.getUTCFullYear(),
          tsDate.getUTCMonth(),
          tsDate.getUTCDate(),
          tsDate.getUTCHours(),
          0,
          0,
          0,
        ),
      );
      const hourEnd = new Date(hourStart.getTime() + 60 * 60 * 1000);
      const bytesOut = Math.floor(150_000 + rng() * 4_500_000);
      events.push({
        id: `${caseId}-benign-${i}`,
        caseId,
        timestamp: hourStart.toISOString(),
        lane: "SRUM",
        sources: ["SRUM"],
        kind: "fact",
        confidence: "high",
        timeWindow: { start: hourStart.toISOString(), end: hourEnd.toISOString() },
        title: `SRUM hourly network bucket: ${proc}`,
        summary: `Routine telemetry (${(bytesOut / (1024 * 1024)).toFixed(2)} MB outbound) aggregated over hourly SRUM window.`,
        processName: proc,
        isTamper: false,
        isBenign: true,
        granularity: "hourly",
        srumBytesOutbound: bytesOut,
        details: {
          process: proc,
          bytesOutbound: bytesOut,
          granularity: "hourly",
        },
      });
      continue;
    }

    const isPresence = lane === "Amcache" || lane === "ShimCache";
    events.push({
      id: `${caseId}-benign-${i}`,
      caseId,
      timestamp: tsIso,
      lane,
      sources: [lane],
      kind: "fact",
      confidence: isPresence ? "medium" : "high",
      timeWindow: { start: tsIso, end: tsIso },
      title: isPresence ? `${proc} inventory entry (${lane})` : `${lane}: ${proc}`,
      summary: isPresence
        ? `${lane} catalog record for ${proc} — presence evidence, not proof of execution.`
        : `Normal ${lane} activity observed for ${proc}.`,
      processName: proc,
      filePath: path,
      isTamper: false,
      isBenign: true,
      granularity: "exact",
      eventRecordId: lane === "EVTX" ? 700 + i : undefined,
      eventId: lane === "EVTX" ? 4688 : undefined,
      details: {
        artifact: lane,
        process: proc,
        path,
        ...(isPresence ? { disclaimer: "presence evidence, not proof of execution" } : {}),
      },
    });
  }

  return events;
}

export function createDemoTimelines(): Record<string, TimelineEvent[]> {
  const labBenign = generateBenignEvents(DEMO_CASE_ID, 524, 0x54524143);

  const labForensicEvents: TimelineEvent[] = [
    {
      id: "evt-lab-01-drop",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:11:04.000Z",
      lane: "MFT",
      sources: ["MFT"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:11:04.000Z", end: "2026-11-30T03:11:04.000Z" },
      mitreId: "T1070.006",
      title: "Timestomped binary dropped: svchost_update.exe",
      summary:
        "$FILE_NAME creation is 2026-11-30 03:11:04 UTC while $STANDARD_INFORMATION creation was forged to 2021-04-12 09:15:00 UTC.",
      processName: "svchost_update.exe",
      filePath: "C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe",
      isTamper: true,
      isBenign: false,
      granularity: "exact",
      details: {
        siCreatedUtc: "2021-04-12T09:15:00.000Z",
        fnCreatedUtc: "2026-11-30T03:11:04.000Z",
        mftEntry: 94812,
        deltaDays: 2058,
      },
    },
    {
      id: "evt-lab-02-shimcache",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:11:18.000Z",
      lane: "ShimCache",
      sources: ["ShimCache"],
      kind: "fact",
      confidence: "medium",
      timeWindow: { start: "2026-11-30T03:11:18.000Z", end: "2026-11-30T03:11:18.000Z" },
      title: "ShimCache entry: svchost_update.exe",
      summary:
        "AppCompatCache observed C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe — presence evidence, not proof of execution.",
      processName: "svchost_update.exe",
      filePath: "C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe",
      isTamper: false,
      isBenign: false,
      granularity: "exact",
      details: {
        artifact: "ShimCache",
        disclaimer: "presence evidence, not proof of execution",
      },
    },
    {
      id: "evt-lab-03-svchost-exec",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:12:05.000Z",
      lane: "Prefetch",
      sources: ["Prefetch"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:12:05.000Z", end: "2026-11-30T03:12:05.000Z" },
      mitreId: "T1036.005",
      title: "Prefetch execution: svchost_update.exe",
      summary: "SVCHOST_UPDATE.EXE-9F2011AA.pf records run count 1 at 03:12:05 UTC.",
      processName: "svchost_update.exe",
      filePath: "C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe",
      isTamper: false,
      isBenign: false,
      granularity: "exact",
      details: {
        prefetchFile: "SVCHOST_UPDATE.EXE-9F2011AA.pf",
        runCount: 1,
      },
    },
    {
      id: "evt-lab-04-amcache-mimikatz",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:14:10.000Z",
      lane: "Amcache",
      sources: ["Amcache"],
      kind: "fact",
      confidence: "medium",
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:14:10.000Z" },
      mitreId: "T1003.001",
      title: "Amcache SHA-1 match: mimikatz.exe",
      summary:
        "Amcache.hve records C:\\Users\\Public\\Temp\\mimikatz.exe — presence evidence, not proof of execution.",
      processName: "mimikatz.exe",
      filePath: "C:\\Users\\Public\\Temp\\mimikatz.exe",
      isTamper: false,
      isBenign: false,
      granularity: "exact",
      details: {
        sha1: "6a3d49b81e7c9c2102fa00321d5d8821c8fa0e71",
        disclaimer: "presence evidence, not proof of execution",
      },
    },
    {
      id: "evt-lab-05-prefetch-mimikatz",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:14:22.000Z",
      lane: "Prefetch",
      sources: ["Prefetch"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:14:22.000Z", end: "2026-11-30T03:14:22.000Z" },
      mitreId: "T1003.001",
      title: "Prefetch execution: mimikatz.exe",
      summary:
        "MIMIKATZ.EXE-A1B2C3D4.pf proves execution at 03:14:22 UTC; LSASS handle target referenced.",
      processName: "mimikatz.exe",
      filePath: "C:\\Users\\Public\\Temp\\mimikatz.exe",
      isTamper: false,
      isBenign: false,
      granularity: "exact",
      details: {
        prefetchFile: "MIMIKATZ.EXE-A1B2C3D4.pf",
        runCount: 1,
      },
    },
    {
      id: "evt-lab-06-ghost-mimikatz",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:15:15.000Z",
      lane: "Correlated",
      sources: ["Prefetch", "Amcache", "$UsnJrnl", "MFT"],
      kind: "inference",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
      mitreId: "T1003.001",
      title: "Reconstructed Credential Access (Ghost Process: mimikatz.exe)",
      summary:
        "Inferred execution and credential dump window: Prefetch confirms execution, Amcache confirms binary identity (presence evidence), $MFT lacks active file, and $UsnJrnl records deletion.",
      processName: "mimikatz.exe",
      filePath: "C:\\Users\\Public\\Temp\\mimikatz.exe",
      isTamper: true,
      isBenign: false,
      granularity: "exact",
      details: {
        reconstructionReason:
          "Binary absent from $MFT; Security EVTX 4688/4656 wiped in 1042->1058 gap",
      },
    },
    {
      id: "evt-lab-07-usn-delete",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:16:45.000Z",
      lane: "$UsnJrnl",
      sources: ["$UsnJrnl"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:16:45.000Z", end: "2026-11-30T03:16:45.000Z" },
      mitreId: "T1070.004",
      title: "$UsnJrnl FILE_DELETE: mimikatz.exe",
      summary:
        "Self-deletion of C:\\Users\\Public\\Temp\\mimikatz.exe recorded before journal reset.",
      processName: "mimikatz.exe",
      filePath: "C:\\Users\\Public\\Temp\\mimikatz.exe",
      isTamper: true,
      isBenign: false,
      granularity: "exact",
      details: {
        usnReason: "FILE_DELETE | CLOSE",
      },
    },
    {
      id: "evt-lab-08-usn-reset",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:17:02.000Z",
      lane: "$UsnJrnl",
      sources: ["$UsnJrnl"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:17:02.000Z", end: "2026-11-30T03:17:02.000Z" },
      mitreId: "T1070",
      title: "$UsnJrnl first record anomaly (Journal Reset)",
      summary:
        "Earliest surviving USN record starts at 03:17:02 UTC — significantly later than volume boot baseline.",
      isTamper: true,
      isBenign: false,
      granularity: "exact",
      details: {
        firstUsnRecordUtc: "2026-11-30T03:17:02.000Z",
        expectedEarliestUtc: "2026-11-29T00:00:00.000Z",
      },
    },
    {
      id: "evt-lab-09-evtx-clear",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:18:10.000Z",
      lane: "EVTX",
      sources: ["EVTX"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:18:10.000Z", end: "2026-11-30T03:18:10.000Z" },
      mitreId: "T1070.001",
      title: "Security.evtx cleared (Event ID 1102)",
      summary:
        "Audit log cleared at 03:18:10 UTC. EventRecordID jumps from 1042 to 1058 (15 records missing).",
      isTamper: true,
      isBenign: false,
      granularity: "exact",
      eventRecordId: 1058,
      eventId: 1102,
      details: {
        eventId: 1102,
        previousRecordId: 1042,
        nextRecordId: 1058,
        missingRecords: 15,
      },
    },
    {
      id: "evt-lab-10-srum-exfil",
      caseId: DEMO_CASE_ID,
      timestamp: "2026-11-30T03:00:00.000Z",
      lane: "SRUM",
      sources: ["SRUM"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:00:00.000Z", end: "2026-11-30T04:00:00.000Z" },
      mitreId: "T1041",
      title: "SRUM outbound spike: svchost_update.exe (~1.2 GB)",
      summary:
        "1,288,490,188 bytes (~1.20 GB) outbound recorded for svchost_update.exe during the 03:00–04:00 UTC hourly window.",
      processName: "svchost_update.exe",
      filePath: "C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe",
      isTamper: false,
      isBenign: false,
      granularity: "hourly",
      srumBytesOutbound: 1_288_490_188,
      details: {
        windowUtc: "03:00–04:00 UTC",
        bytesOutbound: 1_288_490_188,
        granularity: "hourly",
      },
    },
  ];

  const allLab = [...labBenign, ...labForensicEvents].sort((a, b) =>
    a.timestamp.localeCompare(b.timestamp),
  );
  const ws04Events = generateBenignEvents(SECONDARY_CASE_ID, 128, 0x57533034).sort((a, b) =>
    a.timestamp.localeCompare(b.timestamp),
  );

  return {
    [DEMO_CASE_ID]: allLab,
    [SECONDARY_CASE_ID]: ws04Events,
  };
}

export function createDemoGraphs(): Record<string, GraphData> {
  const labNodes: GraphNode[] = [
    {
      id: "node-host-lab01",
      label: "WIN-LAB01",
      nodeType: "host",
      sources: ["EVTX", "MFT"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:00:00.000Z", end: "2026-11-30T04:00:00.000Z" },
      summary: "Primary lab Windows 11 host under forensic triage.",
      metadata: { hostname: "WIN-LAB01", domain: "LAB.LOCAL" },
    },
    {
      id: "node-proc-svchost-update",
      label: "svchost_update.exe",
      nodeType: "process",
      sources: ["Prefetch", "MFT", "Amcache", "ShimCache", "SRUM"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:11:04.000Z", end: "2026-11-30T04:00:00.000Z" },
      mitreId: "T1070.006",
      summary:
        "Masquerading binary with forged $SI creation (2021) vs $FN creation (2026). Amcache/ShimCache provide presence evidence, not proof of execution; Prefetch confirms execution.",
      isTamper: true,
      metadata: {
        path: "C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe",
        siCreatedUtc: "2021-04-12T09:15:00.000Z",
        fnCreatedUtc: "2026-11-30T03:11:04.000Z",
      },
    },
    {
      id: "node-ghost-mimikatz-proc",
      label: "mimikatz.exe (Ghost Process)",
      nodeType: "ghost-process",
      sources: ["Prefetch", "Amcache", "$UsnJrnl"],
      kind: "inference",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
      mitreId: "T1003.001",
      summary:
        "Reconstructed execution of deleted credential-dumping tool. Prefetch proves execution, Amcache provides presence evidence (not proof of execution), and EVTX process creation record was wiped.",
      isTamper: true,
      metadata: {
        prefetch: "MIMIKATZ.EXE-A1B2C3D4.pf",
        statusOnDisk: "DELETED",
      },
    },
    {
      id: "node-ghost-mimikatz-file",
      label: "C:\\Users\\Public\\Temp\\mimikatz.exe",
      nodeType: "ghost-file",
      sources: ["$UsnJrnl", "MFT", "Amcache"],
      kind: "inference",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
      mitreId: "T1070.004",
      summary:
        "Deleted payload file reconstructed via $UsnJrnl FILE_DELETE record and Amcache hash correlation (absent from active $MFT).",
      isTamper: true,
      metadata: {
        mftPresence: false,
        usnDeleteUtc: "2026-11-30T03:16:45.000Z",
      },
    },
    {
      id: "node-ghost-lsass-access",
      label: "Inferred LSASS Memory Access",
      nodeType: "ghost-process",
      sources: ["Prefetch", "EVTX"],
      kind: "inference",
      confidence: "medium",
      timeWindow: { start: "2026-11-30T03:14:22.000Z", end: "2026-11-30T03:16:00.000Z" },
      mitreId: "T1003.001",
      summary:
        "Reconstructed credential access during Security.evtx gap (EventRecordID 1042 -> 1058) correlated with mimikatz.exe Prefetch execution.",
      isTamper: true,
      metadata: {
        evtxGap: "1042 -> 1058",
      },
    },
    {
      id: "node-evtx-security",
      label: "Security.evtx (Gap 1042→1058)",
      nodeType: "log-channel",
      sources: ["EVTX"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:18:10.000Z", end: "2026-11-30T03:18:10.000Z" },
      mitreId: "T1070.001",
      summary: "Event ID 1102 log wipe observed; 15 EventRecordIDs missing prior to clear event.",
      isTamper: true,
      metadata: { clearEventId: 1102, missingRecords: 15 },
    },
    {
      id: "node-usnjrnl-reset",
      label: "$UsnJrnl (Reset Detected)",
      nodeType: "file",
      sources: ["$UsnJrnl"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:17:02.000Z", end: "2026-11-30T03:17:02.000Z" },
      mitreId: "T1070",
      summary:
        "First surviving USN journal record is 03:17:02 UTC, indicating journal deletion/reset.",
      isTamper: true,
      metadata: { firstRecordUtc: "2026-11-30T03:17:02.000Z" },
    },
    {
      id: "node-srum-exfil",
      label: "SRUM Outbound (~1.2 GB / 03:00–04:00 UTC)",
      nodeType: "network",
      sources: ["SRUM"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:00:00.000Z", end: "2026-11-30T04:00:00.000Z" },
      mitreId: "T1041",
      summary:
        "SRUM hourly window 03:00–04:00 UTC shows 1,288,490,188 bytes (~1.20 GB) sent by svchost_update.exe.",
      metadata: { bytesOutbound: 1_288_490_188, window: "03:00-04:00 UTC" },
    },
  ];

  const labEdges: GraphEdge[] = [
    {
      id: "edge-1",
      source: "node-host-lab01",
      target: "node-proc-svchost-update",
      label: "executes (timestomped)",
      kind: "fact",
      confidence: "high",
      sources: ["Prefetch", "MFT"],
      timeWindow: { start: "2026-11-30T03:11:04.000Z", end: "2026-11-30T03:12:05.000Z" },
    },
    {
      id: "edge-2",
      source: "node-proc-svchost-update",
      target: "node-ghost-mimikatz-file",
      label: "staged / dropped (inferred)",
      kind: "inference",
      confidence: "medium",
      sources: ["$UsnJrnl", "Amcache"],
      timeWindow: { start: "2026-11-30T03:12:05.000Z", end: "2026-11-30T03:14:10.000Z" },
    },
    {
      id: "edge-3",
      source: "node-ghost-mimikatz-file",
      target: "node-ghost-mimikatz-proc",
      label: "spawned before self-delete",
      kind: "inference",
      confidence: "high",
      sources: ["Prefetch", "Amcache", "$UsnJrnl"],
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
    },
    {
      id: "edge-4",
      source: "node-ghost-mimikatz-proc",
      target: "node-ghost-lsass-access",
      label: "credential dump (inferred)",
      kind: "inference",
      confidence: "medium",
      sources: ["Prefetch", "EVTX"],
      timeWindow: { start: "2026-11-30T03:14:22.000Z", end: "2026-11-30T03:16:00.000Z" },
    },
    {
      id: "edge-5",
      source: "node-ghost-mimikatz-proc",
      target: "node-usnjrnl-reset",
      label: "FILE_DELETE -> USN reset",
      kind: "fact",
      confidence: "high",
      sources: ["$UsnJrnl"],
      timeWindow: { start: "2026-11-30T03:16:45.000Z", end: "2026-11-30T03:17:02.000Z" },
    },
    {
      id: "edge-6",
      source: "node-proc-svchost-update",
      target: "node-evtx-security",
      label: "log clear (1102)",
      kind: "inference",
      confidence: "medium",
      sources: ["EVTX", "Prefetch"],
      timeWindow: { start: "2026-11-30T03:18:10.000Z", end: "2026-11-30T03:18:10.000Z" },
    },
    {
      id: "edge-7",
      source: "node-proc-svchost-update",
      target: "node-srum-exfil",
      label: "~1.2 GB outbound (03:00–04:00 UTC)",
      kind: "fact",
      confidence: "high",
      sources: ["SRUM"],
      timeWindow: { start: "2026-11-30T03:00:00.000Z", end: "2026-11-30T04:00:00.000Z" },
    },
  ];

  const ws04Nodes: GraphNode[] = [
    {
      id: "node-ws04-host",
      label: "WIN-WS04",
      nodeType: "host",
      sources: ["EVTX", "MFT"],
      kind: "fact",
      confidence: "high",
      timeWindow: { start: "2026-11-28T16:00:00.000Z", end: "2026-11-28T17:00:00.000Z" },
      summary: "Clean reference workstation.",
      metadata: { hostname: "WIN-WS04" },
    },
  ];

  return {
    [DEMO_CASE_ID]: { nodes: labNodes, edges: labEdges },
    [SECONDARY_CASE_ID]: { nodes: ws04Nodes, edges: [] },
  };
}

export function createDemoFindings(): Record<string, Finding[]> {
  return {
    [DEMO_CASE_ID]: [
      {
        id: "fnd-001",
        caseId: DEMO_CASE_ID,
        title: "Security Event Log Cleared (Event ID 1102) with Record Gap 1042 → 1058",
        description:
          "Security.evtx contains Event ID 1102 at 2026-11-30 03:18:10 UTC alongside an EventRecordID jump from 1042 to 1058 (15 missing records).",
        severity: "critical",
        sources: ["EVTX"],
        kind: "fact",
        confidence: "high",
        timeWindow: { start: "2026-11-30T03:18:10.000Z", end: "2026-11-30T03:18:10.000Z" },
        mitreId: "T1070.001",
        mitreTactic: "Defense Evasion",
        affectedAsset: "WIN-LAB01 / Security.evtx",
        relatedNodeIds: ["node-evtx-security"],
        relatedEventIds: ["evt-lab-09-evtx-clear"],
        recommendation:
          "Correlate Prefetch, Amcache, and $UsnJrnl across the 03:12–03:18 UTC window.",
      },
      {
        id: "fnd-002",
        caseId: DEMO_CASE_ID,
        title: "Reconstructed Self-Deleting Binary Execution: mimikatz.exe",
        description:
          "Prefetch (MIMIKATZ.EXE-A1B2C3D4.pf) confirms execution, Amcache confirms SHA-1 presence (presence evidence, not proof of execution), $MFT entry is absent, and $UsnJrnl logged FILE_DELETE prior to reset.",
        severity: "critical",
        sources: ["Prefetch", "Amcache", "$UsnJrnl", "MFT"],
        kind: "inference",
        confidence: "high",
        timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
        mitreId: "T1003.001",
        mitreTactic: "Credential Access",
        affectedAsset: "C:\\Users\\Public\\Temp\\mimikatz.exe",
        relatedNodeIds: [
          "node-ghost-mimikatz-proc",
          "node-ghost-mimikatz-file",
          "node-ghost-lsass-access",
        ],
        relatedEventIds: [
          "evt-lab-04-amcache-mimikatz",
          "evt-lab-05-prefetch-mimikatz",
          "evt-lab-06-ghost-mimikatz",
        ],
        recommendation: "Rotate all domain and local credentials cached on WIN-LAB01.",
      },
      {
        id: "fnd-003",
        caseId: DEMO_CASE_ID,
        title: "NTFS $SI/$FN Timestomping Detected on svchost_update.exe",
        description:
          "$STANDARD_INFORMATION creation timestamp (2021-04-12 UTC) predates $FILE_NAME creation timestamp (2026-11-30 UTC) by 2,058 days.",
        severity: "critical",
        sources: ["MFT", "Prefetch", "ShimCache"],
        kind: "fact",
        confidence: "high",
        timeWindow: { start: "2026-11-30T03:11:04.000Z", end: "2026-11-30T03:12:05.000Z" },
        mitreId: "T1070.006",
        mitreTactic: "Defense Evasion",
        affectedAsset: "C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe",
        relatedNodeIds: ["node-proc-svchost-update"],
        relatedEventIds: ["evt-lab-01-drop", "evt-lab-02-shimcache", "evt-lab-03-svchost-exec"],
        recommendation: "Acquire svchost_update.exe binary and inspect network indicators.",
      },
      {
        id: "fnd-004",
        caseId: DEMO_CASE_ID,
        title: "USN Change Journal Reset Anomaly",
        description:
          "First surviving $UsnJrnl record starts at 2026-11-30 03:17:02 UTC, significantly after expected boot baseline (2026-11-29 00:00:00 UTC).",
        severity: "high",
        sources: ["$UsnJrnl"],
        kind: "fact",
        confidence: "high",
        timeWindow: { start: "2026-11-30T03:17:02.000Z", end: "2026-11-30T03:17:02.000Z" },
        mitreId: "T1070",
        mitreTactic: "Defense Evasion",
        affectedAsset: "WIN-LAB01 / C:\\$Extend\\$UsnJrnl:$J",
        relatedNodeIds: ["node-usnjrnl-reset"],
        relatedEventIds: ["evt-lab-08-usn-reset"],
        recommendation: "Check for fsutil usn deletejournal activity across surviving artifacts.",
      },
      {
        id: "fnd-005",
        caseId: DEMO_CASE_ID,
        title: "High-Volume Outbound Network Usage (~1.2 GB) from Masqueraded Binary",
        description:
          "SRUM records 1,288,490,188 bytes (~1.20 GB) outbound attributed to svchost_update.exe in the 03:00–04:00 UTC hourly window.",
        severity: "critical",
        sources: ["SRUM"],
        kind: "fact",
        confidence: "high",
        timeWindow: { start: "2026-11-30T03:00:00.000Z", end: "2026-11-30T04:00:00.000Z" },
        mitreId: "T1041",
        mitreTactic: "Exfiltration",
        affectedAsset: "svchost_update.exe",
        relatedNodeIds: ["node-srum-exfil", "node-proc-svchost-update"],
        relatedEventIds: ["evt-lab-10-srum-exfil"],
        recommendation:
          "Inspect firewall/proxy logs for egress flows from WIN-LAB01 between 03:00–04:00 UTC.",
      },
      {
        id: "fnd-006",
        caseId: DEMO_CASE_ID,
        title: "Inferred Post-Dump Staging & Egress Correlation",
        description:
          "Temporal overlap between deleted mimikatz.exe execution and ~1.2 GB outbound SRUM window suggests staged exfiltration via svchost_update.exe.",
        severity: "medium",
        sources: ["Correlated", "SRUM", "Prefetch"],
        kind: "inference",
        confidence: "medium",
        timeWindow: { start: "2026-11-30T03:00:00.000Z", end: "2026-11-30T04:00:00.000Z" },
        mitreId: "T1041",
        mitreTactic: "Exfiltration",
        affectedAsset: "WIN-LAB01",
        relatedNodeIds: ["node-ghost-lsass-access", "node-srum-exfil"],
        relatedEventIds: ["evt-lab-06-ghost-mimikatz", "evt-lab-10-srum-exfil"],
        recommendation: "Verify egress destination IP addresses from perimeter telemetry.",
      },
    ],
    [SECONDARY_CASE_ID]: [],
  };
}

export function createDemoLogIntegrity(): Record<string, LogIntegrityData> {
  const buildBuckets = (hasGap: boolean) => {
    const buckets: LogChannelSummary["buckets"] = [];
    for (let i = 0; i < 24; i++) {
      const startId = 900 + i * 10;
      const endId = startId + 9;
      if (hasGap && i === 14) {
        buckets.push({
          bucketIndex: i,
          startRecordId: startId,
          endRecordId: endId,
          status: "gap",
          missingCount: 8,
        });
      } else if (hasGap && i === 15) {
        buckets.push({
          bucketIndex: i,
          startRecordId: startId,
          endRecordId: endId,
          status: "cleared",
          missingCount: 7,
        });
      } else {
        buckets.push({
          bucketIndex: i,
          startRecordId: startId,
          endRecordId: endId,
          status: "present",
          missingCount: 0,
        });
      }
    }
    return buckets;
  };

  const gaps: LogGap[] = [
    {
      id: "gap-sec-1102",
      channel: "Security",
      startRecordId: 1042,
      endRecordId: 1058,
      missingCount: 15,
      clearEventId: 1102,
      clearedByUser: "WIN-LAB01\\labadmin",
      timeWindow: { start: "2026-11-30T03:13:50.000Z", end: "2026-11-30T03:18:10.000Z" },
      severity: "critical",
      note: "Security log cleared (Event ID 1102); EventRecordID jumped 1042 -> 1058.",
    },
    {
      id: "gap-ps-104",
      channel: "PowerShell/Operational",
      startRecordId: 412,
      endRecordId: 418,
      missingCount: 5,
      clearEventId: 104,
      clearedByUser: "WIN-LAB01\\labadmin",
      timeWindow: { start: "2026-11-30T03:17:40.000Z", end: "2026-11-30T03:18:02.000Z" },
      severity: "high",
      note: "PowerShell operational channel cleared (Event ID 104) 8 seconds before Security clear.",
    },
  ];

  return {
    [DEMO_CASE_ID]: {
      caseId: DEMO_CASE_ID,
      usnResetDetected: true,
      usnFirstRecordAt: "2026-11-30T03:17:02.000Z",
      usnExpectedEarliestAt: "2026-11-29T00:00:00.000Z",
      channels: [
        {
          channel: "Security",
          totalExpectedRecords: 240,
          observedRecords: 225,
          missingRecords: 15,
          integrityStatus: "tampered",
          buckets: buildBuckets(true),
        },
        {
          channel: "System",
          totalExpectedRecords: 240,
          observedRecords: 240,
          missingRecords: 0,
          integrityStatus: "intact",
          buckets: buildBuckets(false),
        },
        {
          channel: "Application",
          totalExpectedRecords: 240,
          observedRecords: 240,
          missingRecords: 0,
          integrityStatus: "intact",
          buckets: buildBuckets(false),
        },
        {
          channel: "PowerShell/Operational",
          totalExpectedRecords: 240,
          observedRecords: 235,
          missingRecords: 5,
          integrityStatus: "tampered",
          buckets: buildBuckets(true),
        },
      ],
      gaps,
    },
    [SECONDARY_CASE_ID]: {
      caseId: SECONDARY_CASE_ID,
      usnResetDetected: false,
      usnFirstRecordAt: "2026-11-26T08:00:00.000Z",
      usnExpectedEarliestAt: "2026-11-26T08:00:00.000Z",
      channels: [
        {
          channel: "Security",
          totalExpectedRecords: 240,
          observedRecords: 240,
          missingRecords: 0,
          integrityStatus: "intact",
          buckets: buildBuckets(false),
        },
        {
          channel: "System",
          totalExpectedRecords: 240,
          observedRecords: 240,
          missingRecords: 0,
          integrityStatus: "intact",
          buckets: buildBuckets(false),
        },
      ],
      gaps: [],
    },
  };
}

export function createDemoRules(): Rule[] {
  return [
    {
      id: "rule-001",
      name: "EVTX Clear + RecordID Discontinuity",
      description: "Detects Event ID 1102/104 paired with non-contiguous EventRecordID sequences.",
      enabled: true,
      severity: "critical",
      mitreId: "T1070.001",
      sources: ["EVTX"],
      language: "sigma-like",
      lastModifiedAt: "2026-11-30T02:00:00.000Z",
      code: `title: EVTX Clear & Sequence Gap
id: tg-rule-001
severity: critical
mitre: T1070.001
detection:
  selection_clear:
    EventID: [1102, 104]
  condition: selection_clear or record_id_gap > 1`,
    },
    {
      id: "rule-002",
      name: "NTFS $SI vs $FN Timestomp Divergence",
      description: "Flags files where $STANDARD_INFORMATION creation predates $FILE_NAME creation.",
      enabled: true,
      severity: "critical",
      mitreId: "T1070.006",
      sources: ["MFT"],
      language: "yaml",
      lastModifiedAt: "2026-11-30T02:00:00.000Z",
      code: `title: MFT $SI / $FN Timestomping
id: tg-rule-002
severity: critical
mitre: T1070.006
logic:
  si_created < fn_created - 60s`,
    },
    {
      id: "rule-003",
      name: "Ghost Binary Reconstruction (Prefetch + USN Delete)",
      description:
        "Creates an Inference Ghost Node when Prefetch exists for a binary deleted from $MFT.",
      enabled: true,
      severity: "critical",
      mitreId: "T1070.004",
      sources: ["Prefetch", "$UsnJrnl", "MFT", "Amcache"],
      language: "yaml",
      lastModifiedAt: "2026-11-30T02:00:00.000Z",
      code: `title: Ghost Execution Reconstruction
id: tg-rule-003
output_kind: inference
confidence: high
requirements:
  - prefetch_present == true
  - mft_active_record == false
  - usn_reason contains FILE_DELETE`,
    },
    {
      id: "rule-004",
      name: "SRUM Hourly Outbound Surge",
      description:
        "Flags processes exceeding 500 MB outbound within an aggregated SRUM hourly window.",
      enabled: true,
      severity: "high",
      mitreId: "T1041",
      sources: ["SRUM"],
      language: "yaml",
      lastModifiedAt: "2026-11-30T02:00:00.000Z",
      code: `title: SRUM Hourly Egress Threshold
id: tg-rule-004
granularity: hourly
threshold_bytes: 524288000`,
    },
  ];
}

export function createDemoReplaySteps(): Record<string, AttackReplayStep[]> {
  return {
    [DEMO_CASE_ID]: [
      {
        stepNumber: 1,
        timestamp: "2026-11-30T03:11:04.000Z",
        title: "Timestomped Drop: svchost_update.exe",
        narrative:
          "Binary written to C:\\ProgramData\\Microsoft\\Cache\\svchost_update.exe with $SI forged to 2021-04-12 UTC while $FN records 2026-11-30 UTC.",
        kind: "fact",
        confidence: "high",
        sources: ["MFT", "ShimCache"],
        mitreId: "T1070.006",
        activeNodeIds: ["node-host-lab01", "node-proc-svchost-update"],
        activeEdgeIds: ["edge-1"],
        isTamperStep: true,
      },
      {
        stepNumber: 2,
        timestamp: "2026-11-30T03:14:10.000Z",
        title: "Staging & Execution of mimikatz.exe (Ghost Node)",
        narrative:
          "Amcache records binary identity (presence evidence, not proof of execution) and Prefetch confirms execution at 03:14:22 UTC.",
        kind: "inference",
        confidence: "high",
        sources: ["Prefetch", "Amcache", "$UsnJrnl"],
        mitreId: "T1003.001",
        activeNodeIds: [
          "node-proc-svchost-update",
          "node-ghost-mimikatz-file",
          "node-ghost-mimikatz-proc",
        ],
        activeEdgeIds: ["edge-2", "edge-3"],
        isTamperStep: true,
      },
      {
        stepNumber: 3,
        timestamp: "2026-11-30T03:14:22.000Z",
        title: "Inferred Credential Dump During Log Gap",
        narrative:
          "LSASS access inferred between EventRecordID 1042 and 1058 based on mimikatz.exe Prefetch execution.",
        kind: "inference",
        confidence: "medium",
        sources: ["Prefetch", "EVTX"],
        mitreId: "T1003.001",
        activeNodeIds: ["node-ghost-mimikatz-proc", "node-ghost-lsass-access"],
        activeEdgeIds: ["edge-4"],
        isTamperStep: true,
      },
      {
        stepNumber: 4,
        timestamp: "2026-11-30T03:16:45.000Z",
        title: "Self-Deletion & $UsnJrnl Reset",
        narrative:
          "$UsnJrnl logs FILE_DELETE for mimikatz.exe before the USN journal is reset at 03:17:02 UTC.",
        kind: "fact",
        confidence: "high",
        sources: ["$UsnJrnl"],
        mitreId: "T1070.004",
        activeNodeIds: ["node-ghost-mimikatz-proc", "node-usnjrnl-reset"],
        activeEdgeIds: ["edge-5"],
        isTamperStep: true,
      },
      {
        stepNumber: 5,
        timestamp: "2026-11-30T03:18:10.000Z",
        title: "Security.evtx Cleared (Event 1102)",
        narrative:
          "Security log cleared at 03:18:10 UTC leaving a 15-record gap (EventRecordID 1042 -> 1058).",
        kind: "inference",
        confidence: "medium",
        sources: ["EVTX", "Prefetch"],
        mitreId: "T1070.001",
        activeNodeIds: ["node-proc-svchost-update", "node-evtx-security"],
        activeEdgeIds: ["edge-6"],
        isTamperStep: true,
      },
      {
        stepNumber: 6,
        timestamp: "2026-11-30T03:00:00.000Z",
        title: "SRUM Outbound Exfiltration Window (03:00–04:00 UTC)",
        narrative:
          "SRUM records ~1.20 GB outbound from svchost_update.exe across the 03:00–04:00 UTC hourly window.",
        kind: "fact",
        confidence: "high",
        sources: ["SRUM"],
        mitreId: "T1041",
        activeNodeIds: ["node-proc-svchost-update", "node-srum-exfil"],
        activeEdgeIds: ["edge-7"],
        isTamperStep: false,
      },
    ],
    [SECONDARY_CASE_ID]: [],
  };
}

export function createDemoReport(caseObj: Case, findings: Finding[]): ReportData {
  const mitreMap = new Map<string, { id: string; name: string; count: number }>();
  const mitreNames: Record<string, string> = {
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1070.006": "Indicator Removal: Timestomping",
    T1070: "Indicator Removal",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    T1041: "Exfiltration Over C2 Channel",
  };
  for (const f of findings) {
    if (!f.mitreId) continue;
    const prev = mitreMap.get(f.mitreId);
    if (prev) {
      prev.count += 1;
    } else {
      mitreMap.set(f.mitreId, {
        id: f.mitreId,
        name: mitreNames[f.mitreId] ?? f.mitreId,
        count: 1,
      });
    }
  }

  return {
    caseId: caseObj.id,
    generatedAt: "2026-11-30T04:25:00.000Z",
    executiveSummary:
      caseObj.id === DEMO_CASE_ID
        ? "Forensic correlation on WIN-LAB01 uncovered deliberate anti-forensic tampering (Security EVTX Event 1102 clear, USN journal reset, and $SI/$FN timestomping) alongside surviving Prefetch, Amcache, $UsnJrnl, and SRUM evidence reconstructing deleted mimikatz.exe execution and ~1.20 GB outbound transfer."
        : "Baseline inspection on WIN-WS04 confirmed intact event sequences and consistent filesystem timestamps.",
    antiForensicsSummary:
      caseObj.id === DEMO_CASE_ID
        ? [
            "Security.evtx cleared at 2026-11-30 03:18:10 UTC (Event ID 1102, EventRecordID 1042 -> 1058).",
            "$UsnJrnl reset detected (earliest surviving record at 2026-11-30 03:17:02 UTC).",
            "$SI/$FN timestomp on svchost_update.exe (2021-04-12 UTC forged vs 2026-11-30 UTC true $FN).",
            "Self-deleted mimikatz.exe recovered as an Inference Ghost Node from Prefetch + Amcache + $UsnJrnl.",
          ]
        : ["No anti-forensic tampering indicators identified."],
    keyFindingsCount: findings.length,
    ghostNodesCount: caseObj.stats.ghostNodes,
    mitreTechniques: Array.from(mitreMap.values()),
    honestyDisclosures: [
      "Reconstructed items marked Inference represent analyst/engine correlation rather than direct surviving log lines.",
      "ShimCache and Amcache entries are treated strictly as presence evidence, not proof of execution.",
      "SRUM network metrics are reported strictly as hourly windows (e.g. 03:00–04:00 UTC), never exact seconds.",
    ],
  };
}
