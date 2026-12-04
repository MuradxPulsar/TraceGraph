import {
  Check,
  Copy,
  PanelRightClose,
  PanelRightOpen,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { CaspCoreMark } from "@/components/shared/CaspCoreMark";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { truncateHash } from "@/lib/utils";
import type { Case } from "@/types/forensics";

interface TopCaseBarProps {
  activeCase: Case | null;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
}

export function TopCaseBar({ activeCase, inspectorOpen, onToggleInspector }: TopCaseBarProps) {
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
  const hasRealHash = Boolean(
    activeCase?.evidenceHash && !/^0+$/.test(activeCase.evidenceHash),
  );

  return (
    <header className="flex h-[60px] shrink-0 items-center justify-between border-b border-white/[0.09] bg-[#080B10]/95 px-6 backdrop-blur-md">
      <div className="flex min-w-0 items-center gap-4">
        <div data-testid="topbar-brand" className="flex shrink-0 items-center gap-2.5">
          <CaspCoreMark size={26} />
          <div className="flex flex-col leading-none">
            <span className="text-[14px] font-semibold tracking-[-0.02em] text-[#F4F6FA]">
              TraceGraph
            </span>
            <span className="mt-0.5 text-[10px] tracking-[0.02em] text-[#8B94A7]">
              by <span className="font-medium text-white/85">CaspCore</span>
            </span>
          </div>
          <span className="ml-2 h-5 w-px bg-white/[0.09]" aria-hidden="true" />
        </div>

        {activeCase ? (
          <div className="flex min-w-0 items-center gap-3">
            <h1
              data-testid="topbar-case-name"
              className="truncate text-[13.5px] font-medium tracking-[-0.01em] text-[#F4F6FA]"
            >
              {activeCase.name}
            </h1>

            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => void handleCopyHash()}
                  className="hidden items-center gap-1.5 rounded-md border border-white/[0.09] bg-[#050608] px-2.5 py-1 font-forensic text-[11px] text-[#8B94A7] transition-colors duration-150 hover:border-[#2388F5]/50 hover:text-[#F4F6FA] lg:inline-flex"
                >
                  <span>SHA-256 {truncateHash(activeCase.evidenceHash)}</span>
                  {copied ? (
                    <Check className="h-3 w-3 text-[#00FFAA]" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              </TooltipTrigger>
              <TooltipContent className="font-forensic text-[11px]">
                {activeCase.evidenceHash}
              </TooltipContent>
            </Tooltip>

            {hasRealHash && (
              <Badge
                variant="info"
                data-testid="topbar-readonly-badge"
                className="hidden shrink-0 border-[#2388F5]/40 bg-[#2388F5]/10 text-[#60A5FA] sm:inline-flex"
              >
                <ShieldCheck className="h-3 w-3 text-[#2388F5]" />
                Read-Only Verified
              </Badge>
            )}

            {isTampered ? (
              <Badge
                variant="tamper"
                data-testid="topbar-integrity-status"
                className="shrink-0 border-dashed"
              >
                <ShieldAlert className="h-3 w-3" />
                Tampering Detected
              </Badge>
            ) : (
              <Badge variant="verified" data-testid="topbar-integrity-status" className="shrink-0">
                <ShieldCheck className="h-3 w-3" />
                Integrity Verified
              </Badge>
            )}
          </div>
        ) : (
          <span className="text-xs text-[#8B94A7]">No active case</span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2.5">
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
