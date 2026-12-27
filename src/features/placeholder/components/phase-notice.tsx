import { Info } from "lucide-react";

interface PhaseNoticeProps {
  title: string;
  description: string;
}

export function PhaseNotice({ title, description }: PhaseNoticeProps) {
  return (
    <div
      role="note"
      className="flex items-start gap-3 rounded-md border border-primary/25 bg-primary-muted/60 px-4 py-3 text-xs leading-relaxed"
    >
      <Info
        className="mt-0.5 h-4 w-4 shrink-0 text-primary-hover"
        aria-hidden="true"
      />
      <div className="space-y-0.5">
        <p className="font-mono text-[11px] font-medium uppercase tracking-wider text-primary-hover">
          {title}
        </p>
        <p className="text-muted-foreground">{description}</p>
      </div>
    </div>
  );
}
