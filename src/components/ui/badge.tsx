import { cva, type VariantProps } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium",
  {
    variants: {
      variant: {
        neutral: "border-border-strong bg-surface-elevated text-muted-foreground",
        primary: "border-primary/35 bg-primary-muted text-primary-hover",
        success: "border-success/35 bg-success-muted text-success",
        warning: "border-warning/35 bg-warning-muted text-warning",
        danger: "border-danger/35 bg-danger-muted text-danger",
      },
    },
    defaultVariants: {
      variant: "neutral",
    },
  }
);

export interface BadgeProps
  extends HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}

export { badgeVariants };
