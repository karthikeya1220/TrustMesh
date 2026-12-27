import type { Metadata } from "next";
import { PageHeader } from "@/components/layout/page-header";
import { SecurityLabClient } from "@/features/dashboard/components/security-lab-client";
import {
  loadAgentsForUser,
  loadSecurityEventsForUser,
  loadTasksForUser,
} from "@/features/dashboard/queries";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const metadata: Metadata = {
  title: "Security Lab",
};

export default async function SecurityPage() {
  const principal = await requireAuthenticatedUser("/login");
  const [agents, tasks, securityEvents] = await Promise.all([
    loadAgentsForUser(principal.userId),
    loadTasksForUser(principal.userId),
    loadSecurityEventsForUser(principal.userId),
  ]);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Trust & Security / Security Lab"
        title="Live Adversarial Security Lab"
        description="Execute real impersonation, replay, and unauthorized-access checks directly against TRUSTMESH's production APIs and PostgreSQL guards."
      />
      <SecurityLabClient
        agents={agents}
        tasks={tasks}
        securityEvents={securityEvents}
      />
    </div>
  );
}
