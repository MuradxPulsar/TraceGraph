import type * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium leading-tight transition-colors duration-150",
  {
    variants: {
      variant: {
        neutral: "border-[#1E2330] bg-[#171B24] text-[#8A91A3]",
        accent: "border-[#7C5CFF]/50 bg-[#7C5CFF]/15 text-[#B7A6FF]",
        tamper: "border-[#FF4D5E]/60 bg-[#FF4D5E]/15 text-[#FF4D5E]",
        amber: "border-[#FFB020]/50 bg-[#FFB020]/15 text-[#FFB020]",
        verified: "border-[#2ECC8F]/45 bg-[#2ECC8F]/12 text-[#2ECC8F]",
        info: "border-[#35C7E8]/45 bg-[#35C7E8]/12 text-[#35C7E8]",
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
