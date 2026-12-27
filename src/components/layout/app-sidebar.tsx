"use client";

import {
  Bot,
  ChevronLeft,
  ChevronRight,
  LayoutDashboard,
  ListChecks,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { TrustMeshMark } from "@/components/brand/trustmesh-mark";
import {
  DASHBOARD_NAV_ITEMS,
  type NavIconKey,
} from "@/config/navigation";
import { cn } from "@/lib/utils";

const ICON_MAP: Record<NavIconKey, typeof LayoutDashboard> = {
  "layout-dashboard": LayoutDashboard,
  bot: Bot,
  "list-checks": ListChecks,
  "shield-check": ShieldCheck,
  "shield-alert": ShieldAlert,
  "scroll-text": ScrollText,
};

interface AppSidebarProps {
  mobileOpen: boolean;
  onCloseMobile: () => void;
  collapsed: boolean;
  onToggleCollapsed: () => void;
}

export function AppSidebar({
  mobileOpen,
  onCloseMobile,
  collapsed,
  onToggleCollapsed,
}: AppSidebarProps) {
  const pathname = usePathname();
  const operations = DASHBOARD_NAV_ITEMS.filter(
    (item) => item.section === "operations"
  );
  const assurance = DASHBOARD_NAV_ITEMS.filter(
    (item) => item.section === "assurance"
  );

  const renderGroup = (
    label: string,
    items: typeof DASHBOARD_NAV_ITEMS,
    compact: boolean
  ) => (
    <div className="space-y-1">
      {!compact && (
        <div className="px-3 pb-1 text-[11px] font-medium text-subtle-foreground">
          {label}
        </div>
      )}
      {items.map((item) => {
        const Icon = ICON_MAP[item.icon];
        const isActive =
          pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={onCloseMobile}
            title={compact ? item.title : undefined}
            aria-current={isActive ? "page" : undefined}
            className={cn(
              "group flex items-center rounded-lg border text-[13px] font-medium transition-colors duration-150",
              compact
                ? "justify-center px-2 py-2"
                : "gap-2.5 px-3 py-2",
              isActive
                ? "border-border-strong bg-surface-elevated text-foreground"
                : "border-transparent text-muted-foreground hover:bg-surface-elevated/60 hover:text-foreground"
            )}
          >
            <Icon
              strokeWidth={1.5}
              className={cn(
                "h-4 w-4 shrink-0 transition-colors",
                isActive
                  ? "text-primary"
                  : "text-subtle-foreground group-hover:text-muted-foreground"
              )}
              aria-hidden="true"
            />
            {!compact && <span className="truncate">{item.title}</span>}
          </Link>
        );
      })}
    </div>
  );

  const buildNavContent = (compact: boolean) => (
    <div className="flex h-full flex-col bg-surface">
      <div className="flex h-14 shrink-0 items-center justify-between border-b border-border px-3">
        <Link
          href="/dashboard"
          className={cn(
            "flex items-center overflow-hidden rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-primary",
            compact && "mx-auto"
          )}
          onClick={onCloseMobile}
        >
          {compact ? (
            <span className="flex h-8 w-8 items-center justify-center rounded-md border border-primary/35 bg-primary-muted font-mono text-xs font-semibold text-primary">
              TM
            </span>
          ) : (
            <TrustMeshMark />
          )}
        </Link>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border text-muted-foreground hover:bg-surface-elevated hover:text-foreground lg:hidden"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <nav
        aria-label="Primary dashboard navigation"
        className="flex-1 space-y-6 overflow-y-auto overscroll-contain px-2.5 py-5"
      >
        {renderGroup("Operations", operations, compact)}
        {renderGroup("Trust & Security", assurance, compact)}
      </nav>

      <div className="space-y-2 border-t border-border p-3">
        {!compact && (
          <div className="rounded-lg border border-border bg-background/60 px-3 py-2.5">
            <div className="flex items-center gap-2 text-[11px] font-medium text-foreground">
              <span
                className="h-1.5 w-1.5 rounded-full bg-success"
                aria-hidden="true"
              />
              <span>Control plane live</span>
            </div>
            <p className="mt-1 text-[11px] leading-snug text-muted-foreground">
              Ed25519 identity, RLS and audit trail
            </p>
          </div>
        )}

        <button
          type="button"
          onClick={onToggleCollapsed}
          aria-label={compact ? "Expand sidebar" : "Collapse sidebar"}
          className="hidden w-full items-center justify-center gap-2 rounded-md border border-border bg-surface-elevated/60 px-2 py-1.5 font-mono text-[11px] text-muted-foreground transition-colors hover:bg-surface-elevated hover:text-foreground lg:inline-flex"
        >
          {compact ? (
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <>
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Collapse</span>
            </>
          )}
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside
        className={cn(
          "hidden shrink-0 border-r border-border transition-[width] duration-200 lg:block",
          collapsed ? "w-16" : "w-60"
        )}
      >
        {buildNavContent(collapsed)}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-background/80"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[85vw] border-r border-border shadow-[var(--shadow-popover)]">
            {buildNavContent(false)}
          </aside>
        </div>
      )}
    </>
  );
}
