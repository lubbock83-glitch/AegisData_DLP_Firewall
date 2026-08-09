# AegisData — DLP Firewall for LLM Traffic

**Real-time Data Loss Prevention middleware that sits between your users and external LLM providers. It intercepts every prompt, strips PII before transmission, forwards the sanitized payload, and writes an immutable, encrypted audit record of the whole lifecycle.**

![tests](https://img.shields.io/badge/tests-90_passing-brightgreen)
![catch rate](https://img.shields.io/badge/PII_catch_rate-100%25_on_standard_formats-brightgreen)
![typescript](https://img.shields.io/badge/TypeScript-strict-3178c6)
![next](https://img.shields.io/badge/Next.js-16-000000)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

The problem this solves is now a board-level one: employees paste customer records, credentials, and PHI into chat UIs, and that data lands in a third party's logs. Blocking the tools outright doesn't work — people route around it. AegisData takes the other approach: let the traffic through, but never let the sensitive parts leave the perimeter, and keep a defensible record proving it.

---

## Quick start

Needs Node 20+ and an [Anthropic API key](https://console.anthropic.com). Supabase and Trigger.dev are optional.

```sh
npm install
cp .env.example .env.local
```

Generate an encryption key and paste it into `.env.local` after `AEGIS_ENCRYPTION_KEY=`, then add your Anthropic key after `ANTHROPIC_API_KEY=`:

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

```sh
npm run dev
```

Open **http://localhost:3000**, click a sample prompt, and hit **Send through firewall** to watch the redaction happen. Run `npm test` for the 90-test suite — it needs no external services.

That's the full Live Terminal. The Audit Ledger and Analytics tabs need Supabase; see [Running it](#running-it) below.

---

## The path a prompt takes

```mermaid
flowchart LR
    U["User prompt<br/>(raw, contains PII)"] --> P["/api/proxy"]

    subgraph Perimeter["AegisData perimeter"]
        P --> S["Sanitizer<br/>regex + validators"]
        S --> G{"Policy gate"}
        G -->|"critical + block mode"| B["403 — never forwarded"]
        G -->|"allow"| F["Sanitized payload"]
    end

    F --> C["Anthropic Claude API"]
    C --> R["Response to user"]

    S -.->|"async"| T["Trigger.dev<br/>audit.log"]
    T --> DB[("Supabase<br/>append-only ledger")]
    R -.-> T

    style B fill:#3d1418,stroke:#ff5c5c,color:#ff5c5c
    style Perimeter fill:#0d1117,stroke:#2f81f7
```

The ordering is the product. Sanitization is **synchronous and unconditional** — there is no branch in which a raw prompt reaches the provider, because the function that calls Anthropic only accepts the sanitizer's output. Auditing is **asynchronous** — a logging outage degrades the evidence trail, never the user's request.

---

## The console

A dark-mode operations console built for someone who has thirty seconds and a compliance question.

| Tab | What it answers |
|---|---|
| **Live Terminal** | *"Show me it working."* Type a prompt with real-looking PII and get a side-by-side diff: intercepted (highlighted by severity) vs. transmitted (redaction tokens). Every finding lists category, severity, byte offset, and a non-reversible fingerprint. |
| **Audit Ledger** | *"Prove what left the building."* Paginated, filterable history of every intercepted request. Expand any row to see exactly what was transmitted and what came back. |
| **Analytics** | *"What is this costing and catching?"* Total prompts, PII items prevented, interception rate, risk distribution, entity-type breakdown, daily volume, and the latency the control itself adds. |

---

## Design decisions worth reading

**A 16-digit regex match is not a credit card.** Order numbers, tracking IDs, and timestamps all satisfy `\d{16}`. Every high-noise detector is paired with a validator: Luhn mod-10 for payment cards, ISO 7064 mod-97 for IBANs, and SSA range rules for SSNs (area `000`/`666`/`9xx`, group `00`, serial `0000` were never issued). The regex casts a wide net; the validator decides what's real. That split is what produces a high catch rate without a ledger full of false positives — and a DLP tool that redacts order numbers gets switched off within a week.

**Findings never contain the finding.** A recorded finding carries category, severity, offset, length, and the first 12 hex characters of `SHA-256(value)` — never the matched text. The fingerprint answers *"has this same card appeared in 14 other prompts?"* without the audit table becoming a second copy of the PII it exists to protect.

**Overlaps are arbitrated, not double-counted.** A bare nine-digit run matches both SSN and passport patterns; a card number contains substrings the phone detector likes. Emitting both would inflate the risk score and corrupt the redacted output. Exactly one detector wins each span — highest severity first, then longest match — and redaction rebuilds the string in a single offset-safe pass ([sanitize.ts](src/lib/dlp/sanitize.ts)).

**Detectors are compiled per scan, not shared.** A `/g` regex carries mutable `lastIndex`, so a module-level shared instance makes results depend on call order. That bug is invisible in a single-prompt test and appears under concurrency — there's a regression test pinning it.

**The original is retained but not readable.** Compliance wants the pre-redaction prompt as evidence; security doesn't want a plaintext store of exactly the data the product exists to stop. AES-256-GCM resolves it: a fresh 96-bit IV per record (reuse under one key in GCM leaks the XOR of plaintexts and destroys authentication), a `v1:` envelope prefix so key rotation doesn't need a migration, and an auth tag that makes a tampered row *fail* rather than decrypt to something plausible. The ledger API selects an explicit column list that omits the ciphertext entirely, so the browser can't receive it even by accident.

**Immutability is enforced by the database, not by convention.** `UPDATE` and `DELETE` on the audit tables raise an exception via trigger. An audit log the application can silently rewrite is not evidence, and "we agreed not to modify it" is not a control an auditor accepts.

**RLS on, zero policies.** Every table has row-level security enabled with no permissive policies — nothing is reachable with the anon key. Access is service-role only, from server code.

**The audit is a queued task, not an inline await.** An inline fire-and-forget promise in a serverless function dies when the response returns; an inline `await` lets a Supabase blip turn a successful, correctly-sanitized answer into a 500 the user can't act on. Trigger.dev owns the retry schedule, so "logged later" replaces "logged never." The task is idempotent — a unique constraint on `request_id` means a retry that already succeeded collides and exits clean instead of writing history twice.

**It degrades in tiers, and says which one it's in.** Trigger.dev configured → durable queue. Supabase only → direct write. Neither → sanitize and forward anyway, with `audit: "skipped"` reported in the response and rendered in the UI. Silently pretending to log would be worse than not logging.

---

## Tests

90 tests. The headline requirement is a 100% catch rate on standard PII formats, so [sanitize.test.ts](tests/sanitize.test.ts) is exhaustive over *formats* rather than values — every documented way an SSN, card, email, phone, key, or IBAN is normally written, each asserted individually so a failure names the exact format that regressed.

Every value in the suite is a documented test constant: Stripe/Visa test PANs, the reserved `555-01xx` phone range, `example.com`, RFC 5737 documentation IPs, and published example IBANs. **No real personal data is committed to this repository.**

The false-positive suite carries equal weight — Luhn-failing digit runs, SSA-invalid SSN ranges, bad IBAN check digits, out-of-range IP octets — alongside tests for overlap resolution, statelessness under repeated calls, risk-score capping, and GCM tamper detection.

```
Test Files  2 passed (2)
     Tests  90 passed (90)
```

Writing these paid for itself immediately: the suite caught two real bugs on first run — a Diners Club pattern that rejected 16-digit co-branded cards, and a Google API key pattern one character too strict.

---

## Repo tour

```
src/
  lib/dlp/      detectors.ts  — 9 PII categories, severity-weighted
                luhn.ts       — mod-10 checksum + card network identification
                sanitize.ts   — overlap resolution, redaction, risk scoring
  lib/          crypto.ts     — AES-256-GCM envelope encryption
                claude.ts     — the only module that talks to Anthropic
                supabase.ts   — service-role client, explicit column allowlist
                audit.ts      — three-tier audit dispatch
  trigger/      auditLog.ts   — durable, idempotent ledger write
  app/api/      proxy · ledger · analytics
  components/   Console · LiveTerminal · AuditLedger · Analytics · ui
supabase/
  migrations/   full schema: enums, tables, indexes, immutability triggers,
                analytics rollup function, RLS
tests/          90 tests — sanitization corpus + crypto properties
```

---

## Running it

The minimal path is in [Quick start](#quick-start) above. This section covers the optional services and the integration surface.

**For the Audit Ledger and Analytics tabs**, create a Supabase project, apply the migration, and set `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY`:

```sh
npx -y supabase@2.98.2 link --project-ref YOUR_PROJECT_REF
npx -y supabase@2.98.2 db push
```

**For durable audit writes**, add a [Trigger.dev](https://trigger.dev) project ref and secret key, then:

```sh
npx trigger.dev@latest dev
```

### Using it as a proxy

The console is a demonstration surface; the actual integration point is one HTTP call. Point your existing LLM client at `/api/proxy` instead of the provider:

```sh
curl -X POST http://localhost:3000/api/proxy \
  -H 'Content-Type: application/json' \
  -d '{"prompt": "Refund the card 4242 4242 4242 4242 for jane@example.com", "actor": "svc-support"}'
```

```json
{
  "requestId": "38ca229f-…",
  "sanitizedPrompt": "Refund the card <PII_REDACTED> for <PII_REDACTED>",
  "categories": ["CREDIT_CARD", "EMAIL"],
  "riskScore": 60,
  "riskLevel": "critical",
  "findings": [{ "category": "CREDIT_CARD", "severity": "critical", "start": 21, "end": 40, "fingerprint": "a3f1…" }],
  "response": "…",
  "audit": "queued"
}
```

Set `AEGIS_BLOCK_ON_CRITICAL=true` to make critical findings a hard stop (403, never forwarded) rather than a redaction.

---

## Status and honest limitations

The sanitization pipeline, API surface, schema, and console are complete and verified end-to-end: 90 tests pass, the production build is clean, and interception was confirmed through the running HTTP layer and the browser UI. **The live Anthropic call is code-complete but was not exercised against the real API** during development — no key was available on the build machine — so treat that one hop as untested integration rather than proven.

Two limitations worth stating plainly:

**Regex DLP has a ceiling.** This catches *structured* identifiers reliably. It does not catch unstructured PII — names, street addresses, free-text medical detail, or a novel credential format a vendor shipped last week. "100% catch rate" in the test suite means 100% of the standard *formats* enumerated there, not 100% of all sensitive data a human might type. A production deployment should layer an NER model behind this pass for unstructured entities.

**Redaction is not anonymization.** Stripping direct identifiers still leaves quasi-identifiers that can re-identify someone in combination. That's why dates of birth are detected here — but re-identification risk is a policy question, not a regex one.

Neither of these is a reason not to run it. They're the reasons `AEGIS_BLOCK_ON_CRITICAL` exists.

## License

[MIT](LICENSE)
