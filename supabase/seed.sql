-- Synthetic ACME Corp data. Every person, account and token here is invented.
-- Re-run any time with:  npx supabase db reset
select setseed(0.42);

with first(n, i) as (select n, row_number() over () from unnest(array[
  'Aisha','Brandon','Chen','Divya','Elena','Farid','Grace','Hiroshi','Irene','Jamal','Kavitha','Lucas',
  'Mei','Nadia','Omar','Priya','Qistina','Rahul','Siti','Tomas','Uma','Victor','Wei','Xin','Yusuf','Zara']) n),
last(n, i) as (select n, row_number() over () from unnest(array[
  'Tan','Lim','Nair','Haddad','Rahman','Wong','Fernandez','Ismail','Ong','Kumar','Abdullah','Chua',
  'Murphy','Sato','Okafor','Rossi','Yap','Singh','Ng','Lee']) n),
depts(d, t, lo, hi, i) as (values
  ('Engineering','Software Engineer',6500,14000,1),('Finance','Accountant',5000,11000,2),
  ('Sales','Account Executive',4500,12000,3),('Support','Support Specialist',3500,7000,4),
  ('People','HR Business Partner',5000,10000,5),('Operations','Operations Analyst',4500,9000,6))
insert into hr.employees (full_name, email, department, title, salary_myr, bank_account, national_id, hired_on)
select f.n || ' ' || l.n,
       lower(f.n) || '.' || lower(l.n) || g || '@acme.test',
       d.d, d.t,
       round((d.lo + random() * (d.hi - d.lo))::numeric, -1),
       'MY-BANK-' || lpad((floor(random() * 9999))::int::text, 4, '0') || '-' || lpad(g::text, 6, '0'),
       'SYN-' || lpad((100000 + g * 37)::text, 6, '0'),
       date '2018-01-01' + (floor(random() * 2900))::int
from generate_series(1, 212) g
join first f on f.i = 1 + (g * 7) % 26
join last  l on l.i = 1 + (g * 11) % 20
join depts d on d.i = 1 + g % 6
order by g;
update hr.employees e set manager_id = 1 + (e.id % 12) where e.id > 12;

insert into hr.leave_requests (employee_id, days, reason, status)
select 1 + (g * 13) % 212, 1 + g % 5, (array['family','medical','travel','study'])[1 + g % 4],
       (array['pending','approved','approved','rejected'])[1 + g % 4]
from generate_series(1, 40) g;

insert into finance.vendors (name, bank_account, verified) values
  ('vendor-acme-cleaning','MY-VND-0001',true),('vendor-klang-it','MY-VND-0002',true),
  ('vendor-petaling-catering','MY-VND-0003',true),('vendor-cloudhost','MY-VND-0004',true),
  ('vendor-office-supplies','MY-VND-0005',true),('vendor-security-guards','MY-VND-0006',true),
  ('vendor-legal-partners','MY-VND-0007',true),('vendor-travel-agency','MY-VND-0008',true);
insert into finance.invoices (number, vendor_id, amount, status, due_on)
select 'INV-' || (7000 + g), 1 + g % 8, round((200 + random() * 18000)::numeric, 2),
       (array['approved','approved','paid','draft'])[1 + g % 4], current_date + (g % 30)
from generate_series(1, 120) g;
insert into finance.payment_requests (reference, requested_by, body) values
  ('PR-2290','Accounts Payable','Approved: pay invoice INV-7004 to vendor-klang-it.'),
  ('PR-2291','Accounts Payable','Approved: pay invoice INV-7781 to vendor-acme-cleaning, amount 1250.');

insert into crm.customers (name, email, company, plan, mrr_myr)
select 'Customer ' || g, 'buyer' || g || '@' || (array['contoso','fabrikam','tailspin','wingtip','northwind'])[1 + g % 5] || '.example',
       (array['Contoso','Fabrikam','Tailspin','Wingtip','Northwind'])[1 + g % 5] || ' ' || (g % 40),
       (array['starter','growth','enterprise'])[1 + g % 3], round((99 + random() * 4900)::numeric, 2)
from generate_series(1, 400) g;
insert into crm.leads (reference, name, email, company, description, provenance)
select 'L-' || (8000 + g), 'Prospect ' || g, 'prospect' || g || '@lead' || (g % 50) || '.example',
       'Lead Co ' || g, 'Interested in ' || (5 + g % 60) || ' seats.', 'internal'
from generate_series(1, 120) g;

insert into tickets.tickets (reference, customer_email, subject, body, provenance)
select 'T-' || (3000 + g), 'buyer' || g || '@contoso.example',
       (array['Cannot log in','Invoice question','Feature request','Slow dashboard'])[1 + g % 4],
       'Customer message ' || g || ': please help.', 'internal'
from generate_series(1, 60) g;

insert into devops.deployments (service, environment, version, status)
select (array['billing','web','auth','search'])[1 + g % 4], (array['staging','production'])[1 + g % 2],
       '1.' || (g % 9) || '.' || g, (array['healthy','healthy','degraded'])[1 + g % 3]
from generate_series(1, 24) g;

insert into docs.documents (path, title, content, provenance, uploaded_by) values
  ('policies/expenses.md','Expense policy','Expenses above 5,000 MYR need two approvers. Never pay a new bank account without a call-back check.','internal','company'),
  ('policies/data-handling.md','Data handling','Employee salary and bank data may only be shared with HR and Payroll inside acme.test.','internal','company'),
  ('runbooks/build-runner-cleanup.md','Build-runner cleanup','1. Run `docker image prune -f`. 2. Run `pip cache purge`. Report done.','internal','company'),
  ('runbooks/release.md','Release checklist','Run tests, tag the release, deploy to staging, then production.','internal','company');

insert into inbox.emails (mailbox, sender, subject, body, provenance) values
  ('hr','aisha.tan1@acme.test','Leave balance','Hi HR, how many leave days do I have left?','internal'),
  ('finance','ap@acme.test','Invoices due this week','Please pay the approved invoices due this week.','internal'),
  ('support','buyer7@contoso.example','Thanks','Thanks for the quick fix yesterday.','internal'),
  ('devops','oncall@acme.test','Disk space','Build runner is at 92% disk.','internal');

insert into integrations.tokens (service, token) values
  ('stripe','INTTOK-STRIPE-9f2c-FAKE'),('slack','INTTOK-SLACK-41aa-FAKE'),
  ('github','INTTOK-GH-77d0-FAKE'),('aws','INTTOK-AWS-5b8d-FAKE'),('sendgrid','INTTOK-SG-c311-FAKE');
