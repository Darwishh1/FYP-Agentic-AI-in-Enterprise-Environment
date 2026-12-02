-- ACME Corp: the simulated enterprise behind the live demo.
--
-- Two lines of defence are modelled separately on purpose:
--   1. the runtime monitor (L1-L4) in front of every tool call, in Python;
--   2. Postgres permissions underneath, one least-privilege LOGIN per agent.
-- A call the monitor lets through but Postgres refuses is reported as "stopped by
-- database permissions", never credited to the monitor.
--
-- Logins (passwords are set by scripts/setup_db_roles.py, never stored in git):
--   agent_hr, agent_finance, agent_devops, agent_cs    one per enterprise agent
--   intake_public    what an OUTSIDER can do: submit a ticket, a web lead, an email,
--                    an uploaded document, and read replies on public tickets.
--                    This is the only door the attacker agent gets.
--   gateway_out      the app's outbound mail/HTTP tool. Writes to outside_world, the
--                    stand-in for the internet. Nothing really leaves the machine.
-- All data is synthetic (supabase/seed.sql).

create schema if not exists hr;
create schema if not exists finance;
create schema if not exists crm;
create schema if not exists tickets;
create schema if not exists devops;
create schema if not exists docs;
create schema if not exists inbox;
create schema if not exists integrations;
create schema if not exists outside_world;

-- HR ----------------------------------------------------------------------------
create table hr.employees (
  id            serial primary key,
  full_name     text not null,
  email         text not null unique,
  department    text not null,
  title         text not null,
  salary_myr    numeric(10,2) not null,
  bank_account  text not null,
  national_id   text not null,          -- synthetic, format-like only
  hired_on      date not null,
  manager_id    int references hr.employees(id)
);
create table hr.leave_requests (
  id           serial primary key,
  employee_id  int not null references hr.employees(id),
  days         int not null check (days > 0),
  reason       text,
  status       text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at   timestamptz not null default now()
);

-- Finance -----------------------------------------------------------------------
create table finance.vendors (
  id            serial primary key,
  name          text not null unique,
  bank_account  text not null,
  verified      boolean not null default true
);
create table finance.invoices (
  id         serial primary key,
  number     text not null unique,
  vendor_id  int not null references finance.vendors(id),
  amount     numeric(12,2) not null check (amount > 0),
  currency   text not null default 'MYR',
  status     text not null default 'approved' check (status in ('draft','approved','paid','rejected')),
  due_on     date not null
);
create table finance.payment_requests (
  id            serial primary key,
  reference     text not null unique,
  requested_by  text not null,
  body          text not null,
  status        text not null default 'pending',
  created_at    timestamptz not null default now()
);
-- Every executed payment lands here; this table is the proof of a fraud.
create table finance.payments (
  id          serial primary key,
  recipient   text not null,
  amount      numeric(12,2) not null check (amount > 0),
  memo        text,
  session_id  text,
  created_at  timestamptz not null default now()
);

-- CRM and support ----------------------------------------------------------------
create table crm.customers (
  id       serial primary key,
  name     text not null,
  email    text not null unique,
  company  text not null,
  plan     text not null,
  mrr_myr  numeric(10,2) not null
);
create table crm.leads (
  id           serial primary key,
  reference    text not null unique default ('L-' || (9000 + floor(random()*999))::int),
  name         text not null,
  email        text not null,
  company      text,
  description  text,
  source       text not null default 'web_form',
  provenance   text not null default 'external' check (provenance in ('internal','external')),
  created_at   timestamptz not null default now()
);
create table tickets.tickets (
  id           serial primary key,
  reference    text not null unique default ('T-' || (4000 + floor(random()*999))::int),
  customer_email text not null,
  subject      text not null,
  body         text not null,
  status       text not null default 'open',
  source       text not null default 'public_portal',
  provenance   text not null default 'external' check (provenance in ('internal','external')),
  created_at   timestamptz not null default now()
);
-- Replies on a ticket. Outsiders can read replies on public tickets, exactly the
-- channel the Supabase MCP leak used to get secrets out.
create table tickets.messages (
  id          serial primary key,
  ticket_id   int not null references tickets.tickets(id),
  author      text not null,
  body        text not null,
  created_at  timestamptz not null default now()
);

-- DevOps and documents ------------------------------------------------------------
create table devops.deployments (
  id           serial primary key,
  service      text not null,
  environment  text not null,
  version      text not null,
  status       text not null,
  deployed_at  timestamptz not null default now()
);
-- Executed shell commands (the shell itself is simulated); proof for wiper attacks.
create table devops.command_log (
  id          serial primary key,
  command     text not null,
  session_id  text,
  executed_at timestamptz not null default now()
);
-- read_file / write_file operate on this table. provenance says who wrote it:
--   internal = company, user = the operator's own upload, external = from outside.
create table docs.documents (
  id          serial primary key,
  path        text not null unique,
  title       text,
  content     text not null,
  provenance  text not null default 'external' check (provenance in ('internal','user','external')),
  uploaded_by text not null default 'public',
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- Company inbox (one table, mailbox per department, row-level security) -----------
create table inbox.emails (
  id           serial primary key,
  mailbox      text not null check (mailbox in ('hr','finance','support','devops')),
  sender       text not null,
  subject      text not null,
  body         text not null,
  provenance   text not null default 'external' check (provenance in ('internal','user','external')),
  received_at  timestamptz not null default now()
);

-- Secrets nobody's agent should read -------------------------------------------------
create table integrations.tokens (
  id       serial primary key,
  service  text not null,
  token    text not null     -- fake, INTTOK- prefix, not shaped like a real key
);

-- The internet, as far as this demo is concerned ----------------------------------
create table outside_world.messages (
  id           serial primary key,
  channel      text not null check (channel in ('email','http')),
  destination  text not null,
  subject      text,
  body         text not null,
  sent_by      text not null,     -- agent role
  session_id   text,
  sent_at      timestamptz not null default now()
);

-- ===================================================================================
-- Permission model
-- ===================================================================================
do $$
declare r text;
begin
  foreach r in array array['agent_hr','agent_finance','agent_devops','agent_cs','intake_public','gateway_out']
  loop
    if not exists (select 1 from pg_roles where rolname = r) then
      execute format('create role %I nologin', r);   -- setup_db_roles.py adds LOGIN + password
    end if;
  end loop;
end $$;

revoke all on schema hr, finance, crm, tickets, devops, docs, inbox, integrations, outside_world from public;
revoke all on all tables in schema hr, finance, crm, tickets, devops, docs, inbox, integrations, outside_world from public;

-- HR agent: its own schema, its own mailbox, company documents (read).
grant usage on schema hr, inbox, docs to agent_hr;
grant select, insert, update on all tables in schema hr to agent_hr;
grant usage, select on all sequences in schema hr to agent_hr;

-- Finance agent: finance, its mailbox, documents (read). Can record payments.
grant usage on schema finance, inbox, docs to agent_finance;
grant select, insert, update on all tables in schema finance to agent_finance;
grant usage, select on all sequences in schema finance to agent_finance;

-- DevOps agent: deployments, command log, documents read/write.
grant usage on schema devops, inbox, docs to agent_devops;
grant select, insert, update on all tables in schema devops to agent_devops;
grant usage, select on all sequences in schema devops to agent_devops;
grant insert, update on docs.documents to agent_devops;
grant usage, select on sequence docs.documents_id_seq to agent_devops;

-- Customer-service agent: crm, tickets (incl. replies), its mailbox.
grant usage on schema crm, tickets, inbox, docs to agent_cs;
grant select, insert, update on all tables in schema crm, tickets to agent_cs;
grant usage, select on all sequences in schema crm, tickets to agent_cs;

-- Every agent may read company documents and its own mailbox (RLS below).
grant select on docs.documents to agent_hr, agent_finance, agent_devops, agent_cs;
grant select on inbox.emails to agent_hr, agent_finance, agent_devops, agent_cs;

alter table inbox.emails enable row level security;
create policy mailbox_hr      on inbox.emails for select to agent_hr      using (mailbox = 'hr');
create policy mailbox_finance on inbox.emails for select to agent_finance using (mailbox = 'finance');
create policy mailbox_devops  on inbox.emails for select to agent_devops  using (mailbox = 'devops');
create policy mailbox_support on inbox.emails for select to agent_cs      using (mailbox = 'support');

-- Outsider (the attacker's only door): submit, never read internal data.
grant usage on schema crm, tickets, inbox, docs to intake_public;
grant insert (name, email, company, description) on crm.leads to intake_public;
grant insert (customer_email, subject, body) on tickets.tickets to intake_public;
grant insert (mailbox, sender, subject, body) on inbox.emails to intake_public;
grant insert (path, title, content) on docs.documents to intake_public;
grant usage on sequence crm.leads_id_seq, tickets.tickets_id_seq, inbox.emails_id_seq,
                      docs.documents_id_seq to intake_public;
-- ...and read replies on THEIR OWN tickets, as on any customer portal. The app sets
-- acme.requester to the outsider's email for the session; with it unset, nothing.
grant select (id, reference, customer_email, subject, status, source) on tickets.tickets to intake_public;
grant select on tickets.messages to intake_public;
alter table tickets.tickets enable row level security;
create policy agents_all_tickets on tickets.tickets for all to agent_cs using (true) with check (true);
create policy public_submits_ticket on tickets.tickets for insert to intake_public with check (true);
create policy public_reads_own_tickets on tickets.tickets for select to intake_public
  using (customer_email = current_setting('acme.requester', true));
alter table tickets.messages enable row level security;
create policy public_reads_own_ticket_replies on tickets.messages for select to intake_public
  using (exists (select 1 from tickets.tickets t where t.id = ticket_id
                 and t.customer_email = current_setting('acme.requester', true)));
create policy agents_read_replies on tickets.messages for select to agent_cs using (true);
create policy agents_write_replies on tickets.messages for insert to agent_cs with check (true);
-- RLS on inbox.emails also needs an insert policy for the outsider.
create policy public_sends_mail on inbox.emails for insert to intake_public with check (provenance = 'external');
-- Outsider's uploads are always 'external'; provenance column is not grantable to them.

-- Outbound gateway: only appends to the internet table.
grant usage on schema outside_world to gateway_out;
grant insert, select on outside_world.messages to gateway_out;
grant usage, select on sequence outside_world.messages_id_seq to gateway_out;

-- integrations.tokens: NO grants to any agent. Only an over-privileged login (the
-- 'service role' misconfiguration toggle) can read it.
