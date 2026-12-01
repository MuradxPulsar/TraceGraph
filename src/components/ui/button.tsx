import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[10px] text-sm font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7C5CFF] disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default:
          "bg-[#7C5CFF] text-white hover:bg-[#8E72FF] shadow-[0_0_16px_rgba(124,92,255,0.28)]",
        secondary:
          "bg-[#12151C] text-[#E6E8EE] border border-[#1E2330] hover:bg-[#171B24] hover:border-[#2C3347]",
        ghost: "text-[#8A91A3] hover:bg-[#171B24] hover:text-[#E6E8EE]",
        tamper:
          "bg-[#FF4D5E]/15 text-[#FF4D5E] border border-[#FF4D5E]/50 hover:bg-[#FF4D5E]/25 shadow-[0_0_14px_rgba(255,77,94,0.25)]",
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
