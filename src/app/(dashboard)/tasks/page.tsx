import type { Metadata } from "next";
import { PageHeader } from "@/components/layout/page-header";
import { TaskWorkspaceClient } from "@/features/dashboard/components/task-workspace-client";
import { loadTasksForUser } from "@/features/dashboard/queries";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const metadata: Metadata = {
  title: "Task Workspace",
};

export default async function TasksPage(props?: {
  searchParams?: Promise<{ selected?: string }>;
}) {
  const principal = await requireAuthenticatedUser("/login");
  const [tasks, params] = await Promise.all([
    loadTasksForUser(principal.userId),
    props?.searchParams ?? Promise.resolve({} as { selected?: string }),
  ]);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Operations / Task Workspace"
        title="Multi-Agent Orchestration"
        description="Submit customer feedback, discover Scout, Analyst & Auditor automatically, execute sequentially, cancel between steps, and inspect honest verification evidence."
      />
      <TaskWorkspaceClient
        initialTasks={tasks}
        initialSelectedId={params.selected}
      />
    </div>
  );
}
