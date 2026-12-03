import type * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium leading-tight transition-colors duration-150",
  {
    variants: {
      variant: {
        neutral: "border-white/[0.09] bg-white/[0.03] text-[#8B94A7]",
        accent: "border-[#2388F5]/45 bg-[#1677D2]/15 text-[#3B9EFF]",
        tamper: "border-dashed border-[#F59E0B]/70 bg-[#F59E0B]/12 text-[#F59E0B]",
        amber: "border-[#F59E0B]/45 bg-[#F59E0B]/10 text-[#F59E0B]",
        verified: "border-[#00FFAA]/35 bg-[#00FFAA]/10 text-[#00FFAA]",
        info: "border-[#3B9EFF]/40 bg-[#1677D2]/12 text-[#3B9EFF]",
      },
    },
    defaultVariants: {
      variant: "neutral",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
