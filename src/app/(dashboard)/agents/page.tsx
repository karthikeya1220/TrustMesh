import type { Metadata } from "next";
import { PageHeader } from "@/components/layout/page-header";
import { AgentExplorerClient } from "@/features/dashboard/components/agent-explorer-client";
import { loadAgentsForUser } from "@/features/dashboard/queries";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const metadata: Metadata = {
  title: "Agent Explorer",
};

export default async function AgentsPage() {
  const principal = await requireAuthenticatedUser("/login");
  const agents = await loadAgentsForUser(principal.userId);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Operations / Agent Explorer"
        title="Agent Directory & Trust Profiles"
        description="Search and filter active agents, capabilities, and Bayesian-smoothed reputation backed exclusively by independently verified receipts."
      />
      <AgentExplorerClient agents={agents} />
    </div>
  );
}
