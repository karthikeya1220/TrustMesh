import { cn } from "@/lib/utils";

interface TrustMeshMarkProps {
  className?: string;
  showWordmark?: boolean;
}

export function TrustMeshMark({
  className,
  showWordmark = true,
}: TrustMeshMarkProps) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <svg
        width="24"
        height="24"
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        <path
          d="M12 2L20.5 6.9V17.1L12 22L3.5 17.1V6.9L12 2Z"
          stroke="#3B82F6"
          strokeWidth="1.5"
          fill="rgba(59, 130, 246, 0.1)"
        />
        <path
          d="M12 6.5L16.5 9.1V14.9L12 17.5L7.5 14.9V9.1L12 6.5Z"
          stroke="#E6EDF7"
          strokeWidth="1.25"
        />
        <circle cx="12" cy="12" r="1.75" fill="#3B82F6" />
      </svg>
      {showWordmark && (
        <span className="font-mono text-sm font-semibold tracking-[0.14em] text-foreground">
          TRUSTMESH
        </span>
      )}
    </span>
  );
}
