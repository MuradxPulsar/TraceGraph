import {
  Activity,
  Briefcase,
  CheckCircle2,
  FolderPlus,
  GitBranch,
  Monitor,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  User,
} from "lucide-react";
import { useMemo, useState } from "react";
import { UtcTimestamp } from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { cn, truncateHash } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type { Case } from "@/types/forensics";

type IntegrityFilter = "all" | Case["integrityStatus"];

export function CaseManagerView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const selectCase = useTraceStore((s) => s.selectCase);
  const createCase = useTraceStore((s) => s.createCase);
  const setActiveScreen = useTraceStore((s) => s.setActiveScreen);

  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<IntegrityFilter>("all");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [name, setName] = useState("");
  const [hostName, setHostName] = useState("");
  const [osVersion, setOsVersion] = useState("Windows 11 Pro 24H2");
  const [examiner, setExaminer] = useState("A. Mercer (Lab IR)");
  const [summary, setSummary] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const filteredCases = useMemo(() => {
    const q = query.trim().toLowerCase();
    return cases.filter((c) => {
      if (statusFilter !== "all" && c.integrityStatus !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.hostName.toLowerCase().includes(q) ||
        c.examiner.toLowerCase().includes(q) ||
        c.evidenceHash.toLowerCase().includes(q) ||
        c.summary.toLowerCase().includes(q)
      );
    });
  }, [cases, query, statusFilter]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSubmitting(true);
    try {
      await createCase({
        name: name.trim(),
        hostName: hostName.trim() || "WIN-TRIAGE01",
        osVersion: osVersion.trim() || "Windows 11 Pro 24H2",
        examiner: examiner.trim() || "Lab Examiner",
        summary: summary.trim() || undefined,
      });
      setName("");
      setHostName("");
      setSummary("");
      setDialogOpen(false);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <Badge variant="accent">Screen 1</Badge>
            <span className="font-forensic text-xs text-[#8A91A3]">
              {cases.length} {cases.length === 1 ? "case" : "cases"} in workspace
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
          >
            Case Manager
          </h2>
          <p className="mt-1 text-sm text-[#8A91A3]">
            Select an investigation workspace, inspect integrity status, or initialize a new triage
            case.
          </p>
        </div>

        <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
          <DialogTrigger asChild>
            <Button data-testid="new-case-btn">
              <Plus className="h-4 w-4" />
              New Case
            </Button>
          </DialogTrigger>
          <DialogContent data-testid="new-case-dialog">
            <DialogHeader>
              <DialogTitle>Create Forensic Case</DialogTitle>
              <DialogDescription>
                Initialize a dark-room triage workspace. Evidence can be attached immediately in the
                Evidence Wizard.
              </DialogDescription>
            </DialogHeader>

            <form onSubmit={(e) => void handleCreateCase(e)} className="mt-4 flex flex-col gap-3">
              <label className="flex flex-col gap-1 text-xs">
                <span className="font-medium text-[#E6E8EE]">Case Name *</span>
                <input
                  required
                  data-testid="new-case-name-input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g., FIN-02 Lateral Movement Triage"
                  className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 text-sm text-[#E6E8EE] placeholder:text-[#8A91A3]/60 focus:border-[#7C5CFF] focus:outline-none"
                />
              </label>

              <div className="grid grid-cols-2 gap-3">
                <label className="flex flex-col gap-1 text-xs">
                  <span className="font-medium text-[#E6E8EE]">Target Hostname</span>
                  <input
                    data-testid="new-case-host-input"
                    value={hostName}
                    onChange={(e) => setHostName(e.target.value)}
                    placeholder="WIN-TRIAGE01"
                    className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 font-forensic text-xs text-[#E6E8EE] placeholder:text-[#8A91A3]/60 focus:border-[#7C5CFF] focus:outline-none"
                  />
                </label>

                <label className="flex flex-col gap-1 text-xs">
                  <span className="font-medium text-[#E6E8EE]">Examiner</span>
                  <input
                    data-testid="new-case-examiner-input"
                    value={examiner}
                    onChange={(e) => setExaminer(e.target.value)}
                    className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 text-xs text-[#E6E8EE] focus:border-[#7C5CFF] focus:outline-none"
                  />
                </label>
              </div>

              <label className="flex flex-col gap-1 text-xs">
                <span className="font-medium text-[#E6E8EE]">Operating System</span>
                <input
                  value={osVersion}
                  onChange={(e) => setOsVersion(e.target.value)}
                  className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 text-xs text-[#E6E8EE] focus:border-[#7C5CFF] focus:outline-none"
                />
              </label>

              <label className="flex flex-col gap-1 text-xs">
                <span className="font-medium text-[#E6E8EE]">Case Notes</span>
                <textarea
                  rows={2}
                  data-testid="new-case-summary-input"
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Optional scope or acquisition context..."
                  className="rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 text-xs text-[#E6E8EE] placeholder:text-[#8A91A3]/60 focus:border-[#7C5CFF] focus:outline-none"
                />
              </label>

              <DialogFooter>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => setDialogOpen(false)}
                  disabled={submitting}
                >
                  Cancel
                </Button>
                <Button type="submit" data-testid="create-case-submit-btn" disabled={submitting}>
                  {submitting ? "Creating..." : "Create Case"}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      </div>

      {/* Search + Integrity Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#1E2330] bg-[#12151C] p-3">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#8A91A3]" />
          <input
            type="search"
            data-testid="case-search-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search cases by name, host, SHA-256, or examiner..."
            className="h-9 w-full rounded-[8px] border border-[#1E2330] bg-[#0B0D12] pl-9 pr-3 text-xs text-[#E6E8EE] placeholder:text-[#8A91A3] focus:border-[#7C5CFF] focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: "all", label: "All Cases" },
              { id: "tampering-detected", label: "Tampering Detected" },
              { id: "verified", label: "Verified" },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              data-testid={`case-filter-${f.id}`}
              onClick={() => setStatusFilter(f.id)}
              className={cn(
                "rounded-[8px] border px-3 py-1.5 text-xs font-medium transition-colors duration-150",
                statusFilter === f.id
                  ? "border-[#7C5CFF]/60 bg-[#7C5CFF]/15 text-[#E6E8EE]"
                  : "border-[#1E2330] bg-[#0B0D12] text-[#8A91A3] hover:text-[#E6E8EE]",
              )}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Case Cards Grid */}
      {filteredCases.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-2 py-12 text-center">
            <Briefcase className="h-6 w-6 text-[#8A91A3]" />
            <p className="text-sm font-medium text-[#E6E8EE]">No matching cases</p>
            <p className="text-xs text-[#8A91A3]">
              Adjust your search filter or create a new case.
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {filteredCases.map((c) => {
            const isActive = c.id === activeCaseId;
            const isTampered = c.integrityStatus === "tampering-detected";
            return (
              <Card
                key={c.id}
                data-testid={`case-card-${c.id}`}
                className={cn(
                  "flex flex-col justify-between transition-all duration-150",
                  isActive
                    ? "border-[#7C5CFF]/70 shadow-[0_0_18px_rgba(124,92,255,0.2)]"
                    : "hover:border-[#2C3347] hover:bg-[#171B24]/60",
                )}
              >
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {c.isDemo && <Badge variant="accent">Demo Case</Badge>}
                      {isActive && (
                        <Badge variant="info" data-testid={`case-active-badge-${c.id}`}>
                          <CheckCircle2 className="h-3 w-3" />
                          Active
                        </Badge>
                      )}
                      {isTampered ? (
                        <Badge variant="tamper">
                          <ShieldAlert className="h-3 w-3" />
                          Tampering Detected
                        </Badge>
                      ) : (
                        <Badge variant="verified">
                          <ShieldCheck className="h-3 w-3" />
                          Verified
                        </Badge>
                      )}
                    </div>
                    <UtcTimestamp iso={c.updatedAt} className="text-[11px] text-[#8A91A3]" />
                  </div>

                  <CardTitle className="mt-2 text-base">{c.name}</CardTitle>
                  <CardDescription className="line-clamp-2 text-xs leading-relaxed">
                    {c.summary}
                  </CardDescription>
                </CardHeader>

                <CardContent className="flex flex-col gap-4">
                  <div className="grid grid-cols-2 gap-2 rounded-[8px] border border-[#1E2330] bg-[#0B0D12] p-3 text-xs">
                    <div className="flex items-center gap-1.5 text-[#8A91A3]">
                      <Monitor className="h-3.5 w-3.5 text-[#35C7E8]" />
                      <span className="font-forensic text-[#E6E8EE]">{c.hostName}</span>
                    </div>
                    <div className="flex items-center gap-1.5 text-[#8A91A3]">
                      <User className="h-3.5 w-3.5" />
                      <span className="truncate">{c.examiner}</span>
                    </div>
                    <div className="col-span-2 truncate font-forensic text-[11px] text-[#8A91A3]">
                      SHA-256: {truncateHash(c.evidenceHash, 14, 10)}
                    </div>
                  </div>

                  <div className="grid grid-cols-4 gap-2 text-center">
                    <div className="rounded-md border border-[#1E2330] bg-[#0B0D12] py-1.5">
                      <div className="font-forensic text-sm font-semibold text-[#E6E8EE]">
                        {c.stats.totalEvents}
                      </div>
                      <div className="text-[10px] text-[#8A91A3]">Events</div>
                    </div>
                    <div className="rounded-md border border-[#1E2330] bg-[#0B0D12] py-1.5">
                      <div
                        className={cn(
                          "font-forensic text-sm font-semibold",
                          c.stats.ghostNodes > 0 ? "text-[#FF4D5E]" : "text-[#E6E8EE]",
                        )}
                      >
                        {c.stats.ghostNodes}
                      </div>
                      <div className="text-[10px] text-[#8A91A3]">Ghost Nodes</div>
                    </div>
                    <div className="rounded-md border border-[#1E2330] bg-[#0B0D12] py-1.5">
                      <div
                        className={cn(
                          "font-forensic text-sm font-semibold",
                          c.stats.findingsCritical > 0 ? "text-[#FFB020]" : "text-[#E6E8EE]",
                        )}
                      >
                        {c.stats.findingsCritical}
                      </div>
                      <div className="text-[10px] text-[#8A91A3]">Findings</div>
                    </div>
                    <div className="rounded-md border border-[#1E2330] bg-[#0B0D12] py-1.5">
                      <div
                        className={cn(
                          "font-forensic text-sm font-semibold",
                          c.stats.logGaps > 0 ? "text-[#FF4D5E]" : "text-[#2ECC8F]",
                        )}
                      >
                        {c.stats.logGaps}
                      </div>
                      <div className="text-[10px] text-[#8A91A3]">Log Gaps</div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Button
                      size="sm"
                      variant={isActive ? "secondary" : "default"}
                      data-testid={`select-case-${c.id}`}
                      onClick={() => void selectCase(c.id)}
                    >
                      {isActive ? "Selected Workspace" : "Open Case"}
                    </Button>

                    <div className="flex items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          void selectCase(c.id).then(() => setActiveScreen("evidence"));
                        }}
                      >
                        <FolderPlus className="h-3.5 w-3.5" />
                        Evidence
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          void selectCase(c.id).then(() => setActiveScreen("timeline"));
                        }}
                      >
                        <Activity className="h-3.5 w-3.5" />
                        Timeline
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          void selectCase(c.id).then(() => setActiveScreen("graph"));
                        }}
                      >
                        <GitBranch className="h-3.5 w-3.5" />
                        Graph
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
