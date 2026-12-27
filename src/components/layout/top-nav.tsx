"use client";

import { LogOut, Menu, Plus } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DASHBOARD_NAV_ITEMS } from "@/config/navigation";
import { signOutAction } from "@/features/auth/actions";

interface TopNavProps {
  onOpenMobile: () => void;
  userEmail: string | null;
}

export function TopNav({ onOpenMobile, userEmail }: TopNavProps) {
  const pathname = usePathname();
  const current = DASHBOARD_NAV_ITEMS.find(
    (item) => pathname === item.href || pathname.startsWith(`${item.href}/`)
  );

  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-border bg-surface px-4 sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobile}
          aria-label="Open navigation menu"
          className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border text-muted-foreground hover:bg-surface-elevated hover:text-foreground lg:hidden"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>

        <div className="flex min-w-0 items-center gap-2 text-[13px]">
          <span className="hidden text-subtle-foreground sm:inline">
            TrustMesh
          </span>
          <span className="hidden text-border-strong sm:inline">/</span>
          <span className="truncate font-medium text-foreground">
            {current?.title ?? "Workspace"}
          </span>
        </div>
      </div>

      <div className="flex items-center gap-2.5 sm:gap-3">
        <Badge variant="success" className="hidden md:inline-flex">
          <span
            className="h-1.5 w-1.5 rounded-full bg-success"
            aria-hidden="true"
          />
          RLS Enforced
        </Badge>

        {pathname !== "/tasks" && (
          <Button asChild variant="default" size="sm" className="hidden sm:inline-flex">
            <Link href="/tasks">
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>New Task</span>
            </Link>
          </Button>
        )}

        {userEmail && (
          <span
            className="hidden max-w-[180px] truncate rounded-md border border-border bg-background/60 px-2.5 py-1 font-mono text-[11px] text-muted-foreground xl:inline"
            title={userEmail}
          >
            {userEmail}
          </span>
        )}

        <form action={signOutAction}>
          <Button type="submit" variant="secondary" size="sm">
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Sign out</span>
          </Button>
        </form>
      </div>
    </header>
  );
}
