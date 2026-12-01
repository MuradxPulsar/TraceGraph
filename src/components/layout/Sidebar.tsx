import {
  Activity,
  Briefcase,
  FileText,
  FolderPlus,
  GitBranch,
  Play,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  TerminalSquare,
} from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import type { ScreenId } from "@/types/forensics";

interface NavItem {
  id: ScreenId;
  label: string;
  shortLabel: string;
  icon: typeof Briefcase;
}

const NAV_ITEMS: NavItem[] = [
  { id: "cases", label: "Case Manager", shortLabel: "Cases", icon: Briefcase },
  { id: "evidence", label: "Evidence Wizard", shortLabel: "Evidence", icon: FolderPlus },
  { id: "timeline", label: "Timeline", shortLabel: "Timeline", icon: Activity },
  { id: "graph", label: "Ghost Graph", shortLabel: "Graph", icon: GitBranch },
  { id: "log-integrity", label: "Log Integrity", shortLabel: "Logs", icon: ShieldAlert },
  { id: "findings", label: "Findings", shortLabel: "Findings", icon: TerminalSquare },
  { id: "replay", label: "Attack Replay", shortLabel: "Replay", icon: Play },
  { id: "rules", label: "Rule Editor", shortLabel: "Rules", icon: SlidersHorizontal },
  { id: "report", label: "Report", shortLabel: "Report", icon: FileText },
  { id: "settings", label: "Settings & Demo", shortLabel: "Settings", icon: Settings },
];

interface SidebarProps {
  activeScreen: ScreenId;
  onSelectScreen: (screen: ScreenId) => void;
}

export function Sidebar({ activeScreen, onSelectScreen }: SidebarProps) {
  return (
    <aside
      aria-label="Primary navigation"
      className="flex h-full w-16 shrink-0 flex-col items-center justify-between border-r border-[#1E2330] bg-[#0B0D12] py-3"
    >
      <div className="flex flex-col items-center gap-2">
        <div
          className="mb-2 flex h-10 w-10 items-center justify-center rounded-[10px] border border-[#7C5CFF]/50 bg-[#7C5CFF]/15 shadow-[0_0_16px_rgba(124,92,255,0.28)]"
          title="TraceGraph"
        >
          <GitBranch className="h-5 w-5 text-[#7C5CFF]" />
        </div>

        <nav className="flex flex-col items-center gap-1.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeScreen === item.id;
            return (
              <Tooltip key={item.id}>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    data-testid={`nav-${item.id}`}
                    aria-label={item.label}
                    aria-current={active ? "page" : undefined}
                    onClick={() => onSelectScreen(item.id)}
                    className={cn(
                      "group relative flex h-10 w-10 items-center justify-center rounded-[10px] border transition-all duration-150",
                      active
                        ? "border-[#7C5CFF]/70 bg-[#7C5CFF]/15 text-[#E6E8EE] shadow-[0_0_16px_rgba(124,92,255,0.26)]"
                        : "border-transparent text-[#8A91A3] hover:border-[#1E2330] hover:bg-[#12151C] hover:text-[#E6E8EE]",
                    )}
                  >
                    <Icon className="h-[18px] w-[18px]" />
                  </button>
                </TooltipTrigger>
                <TooltipContent side="right">{item.label}</TooltipContent>
              </Tooltip>
            );
          })}
        </nav>
      </div>

      <div className="px-1 text-center font-forensic text-[10px] text-[#8A91A3]">v0.1</div>
    </aside>
  );
}
