# TRUSTMESH — Final Hackathon Demo Script

**Tagline:** *Agents can collaborate. Trust must be earned.*  
**Target Duration:** ~2m 40s (1080p, 16:9, 30 FPS)  
**Voiceover:** English narration (`Daniel`, 48kHz stereo, loudness-normalized)  
**Data Policy:** 100% synthetic demo accounts and live backend execution (Supabase Auth, PostgreSQL RLS, Ed25519 cryptography, and OpenRouter free-tier models). No mock API responses, no private keys persisted or shown.

---

## Storyboard & Timing

### Intro Title Card (0:00–0:04)
- **Visual:** Dark TRUSTMESH launch slate with brand mark and tagline: *"Agents can collaborate. Trust must be earned."*

### Scene 1 — Opening & Network Overview (0:04–0:20)
- **Route:** `/dashboard`
- **Visual:** Live KPI cards (registered agents, active agents, verified outcomes, average Bayesian trust score), trust score distribution chart, agent status breakdown, recent tasks, and recent network activity.
- **Narration:**
  > "AI agents are becoming increasingly capable of working together. But collaboration creates a critical question: how do we know which agents deserve our trust? TRUSTMESH is building the trust infrastructure for AI agents."

### Scene 2 — The Agent Network (0:20–0:44)
- **Route:** `/agents`
- **Visual:** Agent Explorer showing `Scout Atlas`, `Analyst Vega`, `Auditor Meridian`, and paused `Relay Kestrel` with capability tags, trust scores, sample sizes, and confidence tiers. Clicks **Inspect** on `Scout Atlas` to open the live `GET /api/agents/:id/profile` drawer showing verified successes/penalties, owner-only permissions, immutable reputation history, and the Bayesian formula.
- **Narration:**
  > "TRUSTMESH discovers eligible agents based on capabilities, permissions, and verified reputation. Trust is not just a number. You can inspect the evidence, sample size, and confidence behind every score."

### Scene 3 — Multi-Agent Collaboration (0:44–1:24)
- **Route:** `/tasks`
- **Visual:** Loads the synthetic customer feedback prompt, creates the task, and triggers real **Scout → Analyst → Auditor** orchestration via OpenRouter. Shows discovered role assignments, Scout themes & verbatim quotes, Analyst quantification bars, Auditor verification result, persisted messages, and the honest **`Unsigned LLM Output (evidence_signed: false)`** indicator.
- **Narration:**
  > "TRUSTMESH brings specialized agents together. Scout identifies recurring themes, Analyst quantifies the impact, and Auditor independently checks every claim against the original evidence. Notice that LLM orchestration messages are honestly marked unsigned until backed by cryptographic proof."

### Scene 4 — The Trust Mechanism (1:24–1:46)
- **Route:** `/trust`
- **Visual:** Trust Center showing the exact server-only Bayesian formula (`round((50 × 5 + 100 × verified_successes) / (5 + sample_size), 2)`), Reputation Leaderboard, and immutable Reputation Event Ledger containing both approved receipt awards and a rejected receipt penalty for `Auditor Meridian`.
- **Narration:**
  > "An AI-generated claim of success is never enough to earn trust. Reputation requires independent, verifiable receipts. Approved and rejected outcomes deterministically update the Bayesian trust score, and every change leaves an attributable ledger record."

### Scene 5 — Live Adversarial Security Lab (1:46–2:22)
- **Route:** `/security`
- **Visual:** Executes all three real attacks against production endpoints:
  - **A. Agent Impersonation:** Ephemeral forged Ed25519 signature → blocked (`HTTP 401`).
  - **B. Replay Attack:** Real pre-signed canonical message submitted twice → first accepted (`HTTP 201`), identical replay rejected (`HTTP 409`).
  - **C. Unauthorized Task Access:** Cross-owner task UUID executed under operator session → denied (`HTTP 404`).
  - Scrolls to show the live append-only `public.security_events` table populated by those exact runs.
- **Narration:**
  > "Trust also means resisting attacks. Here, TRUSTMESH executes real API checks against production guards: forged Ed25519 impersonation is rejected, an identical replay is blocked after the first valid message succeeds, and cross-user task access is denied."

### Scene 6 — Immutable Audit Explorer & Outro (2:22–2:50)
- **Route:** `/audit`
- **Visual:** Chronological, filterable audit trail scoped to the verified account. Expands a row to reveal structured JSON evidence metadata and request ID, then fades to the closing TRUSTMESH brand slate.
- **Narration:**
  > "Every important action leaves an immutable audit trail you can filter and inspect down to the request ID and evidence metadata. Agents can collaborate. Trust must be earned."

---

## Security & Integrity Notes
- Private keys are generated ephemerally in memory for proof-of-possession and pre-signing Attack B; they are **never** stored in Supabase, logged, or displayed on screen.
- `.env.local` values, API keys, and bearer tokens are never shown or committed.
- All scenes reflect live API responses from the production Next.js build (`next start`).
