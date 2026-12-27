import { NextRequest } from "next/server";
import { describe, expect, it, vi } from "vitest";

const redirectMock = vi.fn((target: string) => {
  throw new Error(`NEXT_REDIRECT:${target}`);
});

vi.mock("next/navigation", () => ({
  redirect: (target: string) => redirectMock(target),
}));

import { updateSession } from "@/lib/supabase/proxy";
import AgentsPage from "@/app/(dashboard)/agents/page";
import AuditPage from "@/app/(dashboard)/audit/page";
import DashboardOverviewPage from "@/app/(dashboard)/dashboard/page";
import SecurityPage from "@/app/(dashboard)/security/page";
import TasksPage from "@/app/(dashboard)/tasks/page";
import TrustPage from "@/app/(dashboard)/trust/page";

describe("route authorization boundaries (H-08)", () => {
  it("proxy redirects unauthenticated visitors away from every protected route", async () => {
    const prevUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const prevKey = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
    const prevAnon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
    delete process.env.NEXT_PUBLIC_SUPABASE_URL;
    delete process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
    delete process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

    try {
      for (const path of [
        "/dashboard",
        "/agents",
        "/tasks",
        "/trust",
        "/security",
        "/audit",
      ]) {
        const req = new NextRequest(`http://localhost:3000${path}`);
        const res = await updateSession(req);
        expect(res.status, `expected redirect for ${path}`).toBe(307);
        expect(res.headers.get("location")).toContain("/login");
      }

      const publicReq = new NextRequest("http://localhost:3000/");
      const publicRes = await updateSession(publicReq);
      expect(publicRes.status).toBe(200);
    } finally {
      if (prevUrl !== undefined) process.env.NEXT_PUBLIC_SUPABASE_URL = prevUrl;
      if (prevKey !== undefined)
        process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY = prevKey;
      if (prevAnon !== undefined)
        process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = prevAnon;
    }
  });

  it("every protected dashboard page independently redirects unauthenticated requests", async () => {
    const pages: Array<[string, () => Promise<unknown> | unknown]> = [
      ["/dashboard", DashboardOverviewPage],
      ["/agents", AgentsPage],
      ["/tasks", TasksPage],
      ["/trust", TrustPage],
      ["/security", SecurityPage],
      ["/audit", AuditPage],
    ];

    for (const [route, Page] of pages) {
      await expect(Promise.resolve().then(() => Page()), `${route} must verify auth`).rejects.toThrow(
        "NEXT_REDIRECT:/login"
      );
    }
  });
});
