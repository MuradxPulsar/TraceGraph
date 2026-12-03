import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[10px] text-sm font-medium transition-[color,background-color,border-color,transform] duration-150 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B9EFF] disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default:
          "bg-[#1677D2] text-white border border-[#3B9EFF]/35 shadow-[inset_0_1px_0_rgba(255,255,255,0.16)] hover:bg-[#2388F5]",
        secondary:
          "bg-[#0C1018] text-[#F4F6FA] border border-white/[0.09] shadow-[inset_0_1px_0_rgba(255,255,255,0.04)] hover:bg-[#121824] hover:border-[#3B9EFF]/40",
        ghost: "text-[#8B94A7] hover:bg-white/[0.05] hover:text-[#F4F6FA]",
        tamper:
          "bg-[#F59E0B]/12 text-[#F59E0B] border border-dashed border-[#F59E0B]/60 hover:bg-[#F59E0B]/20",
      },
      size: {
        default: "h-9 px-4 py-2",
        sm: "h-8 px-3 text-xs",
        icon: "h-9 w-9",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button ref={ref} className={cn(buttonVariants({ variant, size, className }))} {...props} />
  ),
);
Button.displayName = "Button";
