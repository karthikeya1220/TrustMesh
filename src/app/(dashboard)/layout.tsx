import type { ReactNode } from "react";
import { DashboardShell } from "@/components/layout/dashboard-shell";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const dynamic = "force-dynamic";

/**
 * Authoritative server-side gate for all dashboard routes.
 * Re-verifies JWT claims via getClaims() on every render — never trusts
 * proxy redirects or getSession() alone.
 */
export default async function DashboardLayout({
  children,
}: {
  children: ReactNode;
}) {
  const principal = await requireAuthenticatedUser("/login");

  return (
    <DashboardShell userEmail={principal.email}>{children}</DashboardShell>
  );
}
