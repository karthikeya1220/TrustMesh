export type NavIconKey =
  | "layout-dashboard"
  | "bot"
  | "list-checks"
  | "shield-check"
  | "shield-alert"
  | "scroll-text";

export interface NavItem {
  title: string;
  href: string;
  description: string;
  icon: NavIconKey;
  section: "operations" | "assurance";
}

export const DASHBOARD_NAV_ITEMS: readonly NavItem[] = [
  {
    title: "Overview",
    href: "/dashboard",
    description: "Control-plane readiness, trust posture & live activity",
    icon: "layout-dashboard",
    section: "operations",
  },
  {
    title: "Agent Explorer",
    href: "/agents",
    description: "Registered agents, capabilities, trust & identity",
    icon: "bot",
    section: "operations",
  },
  {
    title: "Task Workspace",
    href: "/tasks",
    description: "Scout, Analyst & Auditor orchestration pipeline",
    icon: "list-checks",
    section: "operations",
  },
  {
    title: "Trust Center",
    href: "/trust",
    description: "Verified reputation scoring & evidence ledger",
    icon: "shield-check",
    section: "assurance",
  },
  {
    title: "Security Lab",
    href: "/security",
    description: "Live attack demonstrations & security telemetry",
    icon: "shield-alert",
    section: "assurance",
  },
  {
    title: "Audit Explorer",
    href: "/audit",
    description: "Chronological operator & agent audit history",
    icon: "scroll-text",
    section: "assurance",
  },
] as const;

export const PROTECTED_ROUTE_PREFIXES = [
  "/dashboard",
  "/agents",
  "/tasks",
  "/trust",
  "/security",
  "/audit",
] as const;

export function isProtectedRoute(pathname: string): boolean {
  return PROTECTED_ROUTE_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );
}
