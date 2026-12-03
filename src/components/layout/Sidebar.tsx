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
import { CaspCoreMark } from "@/components/shared/CaspCoreMark";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import type { ScreenId } from "@/types/forensics";

interface NavItem {
  id: ScreenId;
  label: string;
  icon: typeof Briefcase;
}

const NAV_ITEMS: NavItem[] = [
  { id: "cases", label: "Case Manager", icon: Briefcase },
  { id: "evidence", label: "Evidence Intake", icon: FolderPlus },
  { id: "timeline", label: "Timeline", icon: Activity },
  { id: "graph", label: "Causality Graph", icon: GitBranch },
  { id: "log-integrity", label: "Log Integrity", icon: ShieldAlert },
  { id: "findings", label: "Findings", icon: TerminalSquare },
  { id: "replay", label: "Attack Replay", icon: Play },
  { id: "rules", label: "Detection Rules", icon: SlidersHorizontal },
  { id: "report", label: "Forensic Report", icon: FileText },
  { id: "settings", label: "Settings", icon: Settings },
];

interface SidebarProps {
  activeScreen: ScreenId;
  onSelectScreen: (screen: ScreenId) => void;
}

export function Sidebar({ activeScreen, onSelectScreen }: SidebarProps) {
  return (
    <aside
      aria-label="Primary navigation"
      className="flex h-full w-[68px] shrink-0 flex-col items-center border-r border-white/[0.09] bg-[#07090E] py-4"
    >
      <div
        data-testid="app-logo-caspcore"
        className="mb-5 flex h-10 w-10 items-center justify-center rounded-[10px] border border-white/[0.1] bg-[#0C1018] transition-colors duration-200 hover:border-[#2388F5]/55"
        title="TraceGraph by CaspCore"
      >
        <CaspCoreMark size={24} />
      </div>

      <nav className="flex flex-col items-center gap-2">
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
                    "group relative flex h-10 w-10 items-center justify-center rounded-[10px] border transition-[color,background-color,border-color,transform] duration-150 active:scale-[0.96]",
                    active
                      ? "border-[#2388F5]/55 bg-[#1677D2]/16 text-[#F4F6FA]"
                      : "border-transparent text-[#8B94A7] hover:border-white/[0.09] hover:bg-white/[0.04] hover:text-[#F4F6FA]",
                  )}
                >
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute -left-[13px] h-5 w-[2px] rounded-r bg-[#2388F5]"
                    />
                  )}
                  <Icon className="h-[18px] w-[18px]" />
                </button>
              </TooltipTrigger>
              <TooltipContent side="right">{item.label}</TooltipContent>
            </Tooltip>
          );
        })}
      </nav>
    </aside>
  );
}
