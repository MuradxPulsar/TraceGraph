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
          data-testid="app-logo-ms"
          className="mb-2 flex h-10 w-10 items-center justify-center rounded-[10px] border border-[#7C5CFF]/60 bg-[#12151C] shadow-[0_0_16px_rgba(124,92,255,0.32)]"
          title="TraceGraph · MS"
        >
          <svg
            viewBox="0 0 36 36"
            className="h-7 w-7"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            aria-label="MS Logo"
          >
            <rect
              x="1.5"
              y="1.5"
              width="33"
              height="33"
              rx="7.5"
              stroke="#7C5CFF"
              strokeOpacity="0.45"
              strokeWidth="1.2"
            />
            <path
              d="M6.5 25V11L11.5 19.5L16.5 11V25"
              stroke="#E6E8EE"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <path
              d="M28.5 13.2C27.4 11.6 25.6 11 23.8 11C21.3 11 19.8 12.3 19.8 14.2C19.8 16.2 21.5 17 24.1 17.7C26.7 18.4 28.8 19.2 28.8 21.6C28.8 23.7 27.1 25 24.1 25C21.9 25 20.1 24.2 19 22.6"
              stroke="#7C5CFF"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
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
