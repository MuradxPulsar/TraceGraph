import {
  Check,
  Copy,
  PanelRightClose,
  PanelRightOpen,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { truncateHash } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type { Case } from "@/types/forensics";

interface TopCaseBarProps {
  activeCase: Case | null;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
}

export function TopCaseBar({ activeCase, inspectorOpen, onToggleInspector }: TopCaseBarProps) {
  const dataMode = useTraceStore((s) => s.dataMode);
  const [copied, setCopied] = useState(false);

  const handleCopyHash = async () => {
    if (!activeCase) return;
    try {
      await navigator.clipboard.writeText(activeCase.evidenceHash);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  const isTampered = activeCase?.integrityStatus === "tampering-detected";

  return (
    <header className="flex h-14 shrink-0 items-center justify-between border-b border-[#1E2330] bg-[#12151C] px-4">
      <div className="flex min-w-0 items-center gap-3">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-[#7C5CFF]">
            TraceGraph
          </span>
          <span className="text-[#1E2330]">/</span>
        </div>

        {activeCase ? (
          <div className="flex min-w-0 items-center gap-3">
            <h1
              data-testid="topbar-case-name"
              className="truncate text-sm font-semibold text-[#E6E8EE]"
            >
              {activeCase.name}
            </h1>

            <Badge variant="neutral" className="font-forensic">
              {activeCase.hostName}
            </Badge>

            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => void handleCopyHash()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2330] bg-[#0B0D12] px-2.5 py-1 font-forensic text-[11px] text-[#8A91A3] transition-colors duration-150 hover:border-[#2C3347] hover:text-[#E6E8EE]"
                >
                  <span>SHA-256: {truncateHash(activeCase.evidenceHash)}</span>
                  {copied ? (
                    <Check className="h-3 w-3 text-[#2ECC8F]" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              </TooltipTrigger>
              <TooltipContent className="font-forensic text-[11px]">
                {activeCase.evidenceHash} (click to copy)
              </TooltipContent>
            </Tooltip>

            {isTampered ? (
              <Badge
                variant="tamper"
                data-testid="topbar-integrity-status"
                className="shadow-[0_0_12px_rgba(255,77,94,0.25)]"
              >
                <ShieldAlert className="h-3 w-3" />
                Tampering Detected
              </Badge>
            ) : (
              <Badge variant="verified" data-testid="topbar-integrity-status">
                <ShieldCheck className="h-3 w-3" />
                Integrity Verified
              </Badge>
            )}
          </div>
        ) : (
          <span className="text-xs text-[#8A91A3]">Loading active case…</span>
        )}
      </div>

      <div className="flex items-center gap-2">
        <span
          data-testid="topbar-mode-badge"
          className={`hidden rounded-md border px-2 py-1 font-forensic text-[11px] md:inline-block ${
            dataMode === "real"
              ? "border-[#2ECC8F]/40 bg-[#2ECC8F]/10 text-[#2ECC8F]"
              : "border-[#1E2330] bg-[#0B0D12] text-[#8A91A3]"
          }`}
        >
          {dataMode === "real" ? "REAL ENGINE · UTC" : "LAB MOCK MODE · UTC"}
        </span>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          data-testid="toggle-inspector-btn"
          onClick={onToggleInspector}
          aria-expanded={inspectorOpen}
        >
          {inspectorOpen ? (
            <>
              <PanelRightClose className="h-4 w-4" />
              Inspector
            </>
          ) : (
            <>
              <PanelRightOpen className="h-4 w-4" />
              Inspector
            </>
          )}
        </Button>
      </div>
    </header>
  );
}
