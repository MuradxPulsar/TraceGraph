import {
  Check,
  Copy,
  Maximize2,
  Minimize2,
  PanelRightClose,
  PanelRightOpen,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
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
  const [fullscreen, setFullscreen] = useState(false);

  const applyFullscreen = useCallback(async (next: boolean) => {
    const win = globalThis as unknown as { __TAURI_INTERNALS__?: unknown };
    if (win.__TAURI_INTERNALS__) {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        const state = await invoke<boolean>("set_fullscreen", { fullscreen: next });
        setFullscreen(state);
        return;
      } catch {
        // Fallback to browser API if Tauri invoke fails
      }
    }
    try {
      if (next && !document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
        setFullscreen(true);
      } else if (!next && document.fullscreenElement) {
        await document.exitFullscreen();
        setFullscreen(false);
      } else {
        setFullscreen(next);
      }
    } catch {
      // Ignore user-gesture restrictions
    }
  }, []);

  useEffect(() => {
    const syncState = async () => {
      const win = globalThis as unknown as { __TAURI_INTERNALS__?: unknown };
      if (win.__TAURI_INTERNALS__) {
        try {
          const { invoke } = await import("@tauri-apps/api/core");
          const state = await invoke<boolean>("is_fullscreen");
          setFullscreen(state);
          return;
        } catch {
          // ignore
        }
      }
      setFullscreen(Boolean(document.fullscreenElement));
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "F11") {
        e.preventDefault();
        void applyFullscreen(!fullscreen);
      } else if (e.key === "Escape" && fullscreen) {
        e.preventDefault();
        void applyFullscreen(false);
      }
    };

    const onChange = () => {
      void syncState();
    };

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("resize", onChange);
    document.addEventListener("fullscreenchange", onChange);
    void syncState();
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("resize", onChange);
      document.removeEventListener("fullscreenchange", onChange);
    };
  }, [applyFullscreen, fullscreen]);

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
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid="toggle-fullscreen-btn"
              onClick={() => void applyFullscreen(!fullscreen)}
              aria-pressed={fullscreen}
              aria-label={fullscreen ? "Exit Fullscreen (Esc)" : "Enter Fullscreen (F11)"}
            >
              {fullscreen ? (
                <>
                  <Minimize2 className="h-4 w-4 text-[#3B9EFF]" />
                  <span className="hidden sm:inline">Esc · Çıx</span>
                </>
              ) : (
                <Maximize2 className="h-4 w-4" />
              )}
            </Button>
          </TooltipTrigger>
          <TooltipContent className="text-[11px]">
            {fullscreen ? "Tam ekrandan çıx (Esc)" : "Tam ekran (F11)"}
          </TooltipContent>
        </Tooltip>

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
