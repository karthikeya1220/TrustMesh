import Link from "next/link";
import type { ReactNode } from "react";
import { TrustMeshMark } from "@/components/brand/trustmesh-mark";
import { SITE_CONFIG } from "@/config/site";

export default function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col bg-background bg-grid-subtle">
      <header className="border-b border-border bg-surface/95">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-6">
          <Link href="/">
            <TrustMeshMark />
          </Link>
          <span className="font-mono text-[11px] uppercase tracking-wider text-subtle-foreground">
            {SITE_CONFIG.phaseLabel}
          </span>
        </div>
      </header>

      <main className="flex flex-1 items-center justify-center px-6 py-12">
        <div className="w-full max-w-md">{children}</div>
      </main>
    </div>
  );
}
