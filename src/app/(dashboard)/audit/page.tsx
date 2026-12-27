import type { Metadata } from "next";
import { PageHeader } from "@/components/layout/page-header";
import { AuditExplorerClient } from "@/features/dashboard/components/audit-explorer-client";
import { loadAuditEventsForUser } from "@/features/dashboard/queries";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const metadata: Metadata = {
  title: "Audit Explorer",
};

export default async function AuditPage() {
  const principal = await requireAuthenticatedUser("/login");
  const events = await loadAuditEventsForUser(principal.userId);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Trust & Security / Audit Explorer"
        title="Immutable Audit Trail"
        description="Filter chronological events by type, task, agent, or date and expand rows to inspect structured evidence metadata."
      />
      <AuditExplorerClient events={events} />
    </div>
  );
}
