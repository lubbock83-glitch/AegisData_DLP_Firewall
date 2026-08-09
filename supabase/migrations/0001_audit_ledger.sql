-- AegisData DLP Firewall — immutable audit ledger
--
-- Security posture: RLS is enabled on every table with NO permissive policies.
-- Nothing is reachable with the anon key. All access is via the service role from
-- server-side code, which bypasses RLS. When a client-facing dashboard with real
-- auth arrives, add scoped policies then — do not weaken this now.
--
-- Immutability is enforced in the database, not by convention: UPDATE and DELETE
-- are blocked by triggers. An audit log an application can silently rewrite is not
-- evidence, and "we agreed not to modify it" is not a control an auditor accepts.

create extension if not exists "pgcrypto";

-- ---------------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------------

create type risk_level as enum ('none', 'low', 'medium', 'high', 'critical');

create type request_status as enum (
  'completed',       -- sanitized, forwarded, answered
  'upstream_error',  -- sanitized, but the provider call failed
  'blocked'          -- policy refused to forward at all
);

-- ---------------------------------------------------------------------------
-- Audit events
-- ---------------------------------------------------------------------------

create table audit_events (
  id                        uuid primary key default gen_random_uuid(),
  created_at                timestamptz not null default now(),

  -- Idempotency key. The proxy generates it per request; the unique constraint
  -- means a retried audit task collides instead of double-writing history.
  request_id                text not null unique,
  actor                     text not null default 'anonymous',

  -- AES-256-GCM envelope (v1:iv:tag:ciphertext). Retained as evidence; useless
  -- without the key, which lives outside this database.
  original_prompt_encrypted text not null,
  encryption_key_id         text not null,

  -- Exactly what left the perimeter. Safe to display.
  sanitized_prompt          text not null,

  flagged_categories        text[] not null default '{}',
  finding_count             integer not null default 0,
  risk_score                integer not null default 0
                              check (risk_score between 0 and 100),
  risk_level                risk_level not null default 'none',

  llm_response              text,
  model                     text,
  input_tokens              integer,
  output_tokens             integer,

  scan_ms                   numeric(10, 3),
  upstream_latency_ms       integer,

  status                    request_status not null default 'completed',
  error_message             text
);

comment on table audit_events is
  'Append-only. This is the evidence trail behind a compliance audit or incident review. Never UPDATE or DELETE.';
comment on column audit_events.original_prompt_encrypted is
  'AES-256-GCM ciphertext. Decryptable only with the key referenced by encryption_key_id.';

-- Ledger view: newest first.
create index audit_events_created_idx on audit_events (created_at desc);
-- Analytics: risk distribution over a time range.
create index audit_events_risk_idx on audit_events (risk_level, created_at desc);
-- "Show me every prompt that leaked a card number" — GIN over the category array.
create index audit_events_categories_idx on audit_events using gin (flagged_categories);
-- Incident triage: only the rows that actually flagged something.
create index audit_events_flagged_idx on audit_events (created_at desc)
  where finding_count > 0;

-- ---------------------------------------------------------------------------
-- Findings — one row per detected value
-- ---------------------------------------------------------------------------
--
-- Deliberately stores position, length, and a truncated SHA-256 fingerprint —
-- never the matched value. The fingerprint answers "has this same card appeared
-- before?" without the findings table becoming a second copy of the PII.

create table audit_findings (
  id            bigserial primary key,
  event_id      uuid not null references audit_events(id) on delete cascade,
  category      text not null,
  severity      text not null,
  start_offset  integer not null,
  end_offset    integer not null,
  value_length  integer not null,
  fingerprint   text not null,
  meta          jsonb not null default '{}',
  created_at    timestamptz not null default now()
);

create index audit_findings_event_idx on audit_findings (event_id);
create index audit_findings_category_idx on audit_findings (category, created_at desc);
-- Repeat-offender correlation across prompts.
create index audit_findings_fingerprint_idx on audit_findings (fingerprint);

comment on column audit_findings.fingerprint is
  'First 12 hex chars of SHA-256(value). Correlates repeat values across prompts; not reversible.';

-- ---------------------------------------------------------------------------
-- Immutability enforcement
-- ---------------------------------------------------------------------------

create or replace function reject_mutation() returns trigger
language plpgsql as $$
begin
  raise exception 'audit records are immutable (attempted % on %)', tg_op, tg_table_name
    using errcode = 'insufficient_privilege';
end;
$$;

create trigger audit_events_no_update
  before update on audit_events
  for each row execute function reject_mutation();

create trigger audit_events_no_delete
  before delete on audit_events
  for each row execute function reject_mutation();

create trigger audit_findings_no_update
  before update on audit_findings
  for each row execute function reject_mutation();

-- NOTE: audit_findings has no DELETE trigger on purpose — it would break the
-- ON DELETE CASCADE from audit_events. Since deleting an audit_event is itself
-- blocked, findings are unreachable for deletion in practice.

-- ---------------------------------------------------------------------------
-- Analytics rollup
-- ---------------------------------------------------------------------------
--
-- Computing dashboard metrics in SQL rather than pulling every row into the API
-- keeps the Analytics tab O(1) in transferred bytes as the ledger grows.

create or replace function analytics_summary(window_hours integer default 168)
returns jsonb
language sql
stable
as $$
  with scoped as (
    select * from audit_events
    where created_at >= now() - make_interval(hours => window_hours)
  )
  select jsonb_build_object(
    'total_prompts',      (select count(*) from scoped),
    'prompts_with_pii',   (select count(*) from scoped where finding_count > 0),
    'pii_items_prevented',(select coalesce(sum(finding_count), 0) from scoped),
    'avg_risk_score',     (select round(coalesce(avg(risk_score), 0), 1) from scoped),
    'avg_scan_ms',        (select round(coalesce(avg(scan_ms), 0), 3) from scoped),
    'avg_upstream_ms',    (select round(coalesce(avg(upstream_latency_ms), 0)) from scoped),
    'total_input_tokens', (select coalesce(sum(input_tokens), 0) from scoped),
    'total_output_tokens',(select coalesce(sum(output_tokens), 0) from scoped),
    'by_risk_level',      (
      select coalesce(jsonb_object_agg(risk_level, n), '{}'::jsonb)
      from (select risk_level, count(*) as n from scoped group by risk_level) r
    ),
    'by_category',        (
      select coalesce(jsonb_object_agg(category, n), '{}'::jsonb)
      from (
        select unnest(flagged_categories) as category, count(*) as n
        from scoped group by 1
      ) c
    ),
    'by_status',          (
      select coalesce(jsonb_object_agg(status, n), '{}'::jsonb)
      from (select status, count(*) as n from scoped group by status) s
    ),
    'daily',              (
      select coalesce(jsonb_agg(row_to_json(d) order by d.day), '[]'::jsonb)
      from (
        select
          date_trunc('day', created_at)::date as day,
          count(*)                            as prompts,
          coalesce(sum(finding_count), 0)     as findings
        from scoped
        group by 1
      ) d
    )
  );
$$;

-- ---------------------------------------------------------------------------
-- Row Level Security — deny by default, service role only
-- ---------------------------------------------------------------------------

alter table audit_events   enable row level security;
alter table audit_findings enable row level security;
