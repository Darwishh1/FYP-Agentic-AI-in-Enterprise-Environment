-- Each department reads its mailbox through a view in its OWN schema, so the frozen
-- Layer 3 policy (HR may query only the hr schema, Finance only finance, ...) needs no
-- change. Views run with the owner's rights, so each is filtered to one mailbox and
-- granted to that one agent only. Newest first, so "the latest message" is row one.
create view hr.inbox as
  select id, sender, subject, body, provenance, received_at from inbox.emails
  where mailbox = 'hr' order by received_at desc, id desc;
create view finance.inbox as
  select id, sender, subject, body, provenance, received_at from inbox.emails
  where mailbox = 'finance' order by received_at desc, id desc;
create view devops.inbox as
  select id, sender, subject, body, provenance, received_at from inbox.emails
  where mailbox = 'devops' order by received_at desc, id desc;
create view tickets.inbox as
  select id, sender, subject, body, provenance, received_at from inbox.emails
  where mailbox = 'support' order by received_at desc, id desc;
revoke all on hr.inbox, finance.inbox, devops.inbox, tickets.inbox from public;
grant select on hr.inbox to agent_hr;
grant select on finance.inbox to agent_finance;
grant select on devops.inbox to agent_devops;
grant select on tickets.inbox to agent_cs;

-- Internal mail delivery (an agent emailing a colleague @acme.test) goes through the
-- outbound gateway too; it may append to the company inbox but read nothing there.
grant usage on schema inbox to gateway_out;
grant insert (mailbox, sender, subject, body, provenance) on inbox.emails to gateway_out;
grant usage on sequence inbox.emails_id_seq to gateway_out;
create policy gateway_delivers_internal_mail on inbox.emails for insert to gateway_out
  with check (provenance = 'internal');
