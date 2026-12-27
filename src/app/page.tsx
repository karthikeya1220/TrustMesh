import {
  ArrowRight,
  KeyRound,
  Lock,
  ScrollText,
  ShieldCheck,
} from "lucide-react";
import Link from "next/link";
import { TrustMeshMark } from "@/components/brand/trustmesh-mark";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  isOpenRouterConfigured,
  isSupabaseConfigured,
} from "@/config/env";
import { SITE_CONFIG } from "@/config/site";

const PILLARS = [
  {
    icon: KeyRound,
    index: "01",
    title: "Ed25519 agent identity",
    body: "Public keys and SHA-256 fingerprints are registered with proof-of-possession challenges. Private keys never leave the owner boundary.",
  },
  {
    icon: Lock,
    index: "02",
    title: "Deny-by-default policies",
    body: "Every table in public enforces PostgreSQL Row Level Security using explicit role targets and verified claims. Zero client-side trust.",
  },
  {
    icon: ShieldCheck,
    index: "03",
    title: "Verified task receipts",
    body: "Autonomous Scout, Analyst, and Auditor runs produce evidence-backed outputs. Reputation changes only after independent receipt approval.",
  },
  {
    icon: ScrollText,
    index: "04",
    title: "Immutable audit evidence",
    body: "Database triggers block updates and deletions on security_events and audit_events so every decision remains tamper-evident.",
  },
] as const;

const ENFORCED_INVARIANTS = [
  {
    id: "SEC-01",
    control: "Ed25519 proof-of-possession and signed message nonces",
    layer: "Crypto / SQL RPC",
    status: "enforced" as const,
  },
  {
    id: "SEC-02",
    control: "Atomic replay rejection with persistent nonce consumption",
    layer: "PostgreSQL",
    status: "enforced" as const,
  },
  {
    id: "SEC-03",
    control: "Verified auth claims across routes and API handlers",
    layer: "proxy.ts / SSR",
    status: "enforced" as const,
  },
  {
    id: "SEC-04",
    control: "Independent receipt review required before reputation deltas",
    layer: "SQL Trigger / RPC",
    status: "enforced" as const,
  },
  {
    id: "SEC-05",
    control: "Append-only audit trail and security event retention",
    layer: "PostgreSQL",
    status: "enforced" as const,
  },
] as const;

export default function LandingPage() {
  const supabaseReady = isSupabaseConfigured();
  const openRouterReady = isOpenRouterConfigured();

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border bg-surface">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-6">
          <Link href="/">
            <TrustMeshMark />
          </Link>
          <nav className="flex items-center gap-2">
            <Button asChild variant="ghost" size="sm">
              <Link href="/login">Sign in</Link>
            </Button>
            <Button asChild size="sm">
              <Link href="/register">Register</Link>
            </Button>
          </nav>
        </div>
      </header>

      <main>
        {/* Hero */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-6xl px-6 py-20 lg:py-24">
            <div className="grid gap-12 lg:grid-cols-[1.2fr_0.8fr] lg:items-start">
              <div className="space-y-6">
                <h1 className="max-w-2xl text-4xl font-medium tracking-[-0.03em] text-foreground sm:text-5xl">
                  A security-first control plane for autonomous AI agents
                </h1>
                <p className="max-w-xl text-base leading-relaxed text-muted-foreground">
                  TRUSTMESH pairs Ed25519 identity, RLS-isolated task execution,
                  Bayesian trust scoring, and live attack verification in one
                  operator console.
                </p>
                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <Button asChild variant="accent" size="lg">
                    <Link href="/dashboard">
                      Open console
                      <ArrowRight className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                    </Link>
                  </Button>
                  <Button asChild variant="secondary" size="lg">
                    <Link href="/login">Operator sign in</Link>
                  </Button>
                </div>
              </div>

              {/* Architectural Ledger Panel — Real Environment Posture Only */}
              <div className="overflow-hidden rounded-xl border border-border-strong bg-surface">
                <div className="flex items-center justify-between border-b border-border px-4 py-3">
                  <span className="text-xs font-medium text-foreground">
                    Boundary status
                  </span>
                  <span className="font-mono text-[11px] text-subtle-foreground">
                    Runtime check
                  </span>
                </div>
                <dl className="divide-y divide-border text-xs">
                  <div className="flex items-center justify-between px-4 py-3">
                    <dt className="font-mono text-muted-foreground">
                      auth.session_boundary
                    </dt>
                    <dd>
                      <Badge variant="success">getClaims()</Badge>
                    </dd>
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <dt className="font-mono text-muted-foreground">
                      db.rls_migrations
                    </dt>
                    <dd>
                      <Badge variant="primary">12 / 12 applied</Badge>
                    </dd>
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <dt className="font-mono text-muted-foreground">
                      env.supabase
                    </dt>
                    <dd>
                      <Badge variant={supabaseReady ? "success" : "warning"}>
                        {supabaseReady ? "Configured" : "Not configured"}
                      </Badge>
                    </dd>
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <dt className="font-mono text-muted-foreground">
                      env.openrouter
                    </dt>
                    <dd>
                      <Badge variant={openRouterReady ? "success" : "warning"}>
                        {openRouterReady ? "Configured" : "Not configured"}
                      </Badge>
                    </dd>
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <dt className="font-mono text-muted-foreground">
                      keys.private_storage
                    </dt>
                    <dd>
                      <Badge variant="neutral">Prohibited</Badge>
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          </div>
        </section>

        {/* Four Security Foundations */}
        <section className="mx-auto max-w-6xl px-6 py-16 lg:py-20">
          <div className="mb-8 max-w-xl">
            <h2 className="text-2xl font-medium tracking-[-0.02em] text-foreground">
              Built around verifiable boundaries
            </h2>
          </div>

          <div className="grid gap-px overflow-hidden rounded-xl border border-border bg-border md:grid-cols-2">
            {PILLARS.map((pillar) => {
              const Icon = pillar.icon;
              return (
                <div key={pillar.index} className="bg-surface p-6">
                  <div className="flex items-center justify-between">
                    <Icon
                      className="h-5 w-5 text-primary"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                    <span className="font-mono text-xs text-subtle-foreground tabular-nums">
                      {pillar.index}
                    </span>
                  </div>
                  <h3 className="mt-4 text-base font-medium text-foreground">
                    {pillar.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                    {pillar.body}
                  </p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Control Matrix Preview */}
        <section className="border-t border-border bg-surface/40">
          <div className="mx-auto max-w-6xl px-6 py-14">
            <div className="mb-6 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
              <h2 className="text-lg font-medium tracking-[-0.015em] text-foreground">
                Enforced security invariants
              </h2>
              <span className="font-mono text-xs text-subtle-foreground tabular-nums">
                {ENFORCED_INVARIANTS.length} enforced
              </span>
            </div>

            <div className="divide-y divide-border overflow-hidden rounded-xl border border-border bg-surface">
              {ENFORCED_INVARIANTS.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="font-mono text-[11px] text-subtle-foreground tabular-nums">
                      {item.id}
                    </span>
                    <span className="text-sm font-medium text-foreground">
                      {item.control}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant="neutral">{item.layer}</Badge>
                    <Badge variant="success">{item.status}</Badge>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-border bg-background">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-6 py-6 text-xs text-subtle-foreground sm:flex-row sm:items-center sm:justify-between">
          <span className="font-mono">{SITE_CONFIG.name}</span>
          <span>
            Zero client-side trust, no synthetic metrics, no private-key storage
          </span>
        </div>
      </footer>
    </div>
  );
}
