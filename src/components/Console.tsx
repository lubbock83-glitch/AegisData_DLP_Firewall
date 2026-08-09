"use client";

/**
 * Application shell: header, status rail, and the three-tab console.
 *
 * Tab state is local rather than routed. These are three views of one live session,
 * not three destinations — a CISO switching to Analytics and back expects the
 * terminal transcript to still be there, which a route change would discard.
 */
import { useState } from "react";
import { Shield, Terminal, ScrollText, BarChart3 } from "lucide-react";
import { LiveTerminal } from "./LiveTerminal";
import { AuditLedger } from "./AuditLedger";
import { Analytics } from "./Analytics";

type TabId = "terminal" | "ledger" | "analytics";

const TABS: { id: TabId; label: string; icon: typeof Terminal }[] = [
  { id: "terminal", label: "Live Terminal", icon: Terminal },
  { id: "ledger", label: "Audit Ledger", icon: ScrollText },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
];

export function Console() {
  const [tab, setTab] = useState<TabId>("terminal");

  return (
    <div className="aegis-grid min-h-screen">
      <header className="sticky top-0 z-20 border-b border-edge bg-bg/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1400px] flex-wrap items-center gap-4 px-5 py-3">
          <div className="flex items-center gap-2.5">
            <span className="grid size-8 place-items-center rounded-lg border border-accent/40 bg-accent/10 text-accent">
              <Shield size={17} />
            </span>
            <div>
              <h1 className="text-[14px] font-semibold leading-tight tracking-tight">
                AegisData
              </h1>
              <p className="text-[10.5px] leading-tight text-fg-subtle">
                AI Governance &amp; DLP Firewall
              </p>
            </div>
          </div>

          <div className="ml-auto flex items-center gap-2 rounded-lg border border-edge bg-panel px-2.5 py-1.5">
            <span className="size-1.5 animate-pulse-dot rounded-full bg-safe" />
            <span className="font-mono text-[10.5px] uppercase tracking-wider text-fg-muted">
              Proxy active
            </span>
          </div>
        </div>

        <nav className="mx-auto flex max-w-[1400px] gap-1 px-5" aria-label="Console sections">
          {TABS.map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                aria-current={active ? "page" : undefined}
                className={`-mb-px inline-flex items-center gap-2 border-b-2 px-3.5 py-2.5 text-[12.5px] font-medium transition ${
                  active
                    ? "border-accent text-fg"
                    : "border-transparent text-fg-subtle hover:text-fg-muted"
                }`}
              >
                <Icon size={14} />
                {label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-[1400px] px-5 py-5">
        {tab === "terminal" && <LiveTerminal />}
        {tab === "ledger" && <AuditLedger />}
        {tab === "analytics" && <Analytics />}
      </main>

      <footer className="mx-auto max-w-[1400px] px-5 pb-8 pt-2">
        <p className="text-[10.5px] leading-relaxed text-fg-subtle">
          Prompts are sanitized before transmission. Originals are AES-256-GCM encrypted
          and written to an append-only ledger; this console never receives the
          plaintext or the ciphertext.
        </p>
      </footer>
    </div>
  );
}
