# PayeeLock

**No supplier bank change gets paid until it's held, confirmed with the real supplier, approved by a second person, and logged.**

PayeeLock is a payee-safety gate for finance teams of any size, in any country. It runs on the customer's own Claude through MCP (Model Context Protocol). Claude reads the suspicious "our bank details have changed" email, explains the risk and drafts messages. PayeeLock holds the payment, enforces fixed rules and keeps the evidence, and it keeps working for the whole team after the chat ends.

**There is no AI inside the app.** No OpenAI, Anthropic or other AI keys or models; every decision is a deterministic rule. (`GET /health` returns `{"ok":true,"ai_inside":false}`.)

Built for the Volopay Product & Tech take-home: *"Build a business that runs on Claude, with no AI inside it."*

---

## Quick links (for reviewers)

| What | Where |
|---|---|
| Live app | https://payeelock.onrender.com (free hosting: the first load can take up to a minute) |
| Test logins (password `demo1234`) | `priya@shaktiauto.in`: AP clerk, can't approve · `arjun@shaktiauto.in`: finance controller, approver · `meera@kapoorandco.in`: CA firm partner, sees two client companies |
| Claude connector (MCP) link | Log in → **Connect Claude** (also provided in the submission form) |
| Tool and API contract | https://payeelock.onrender.com/docs · machine-readable: https://payeelock.onrender.com/api/v1/spec |
| Free public tools | https://payeelock.onrender.com/verify (check a payee) · https://payeelock.onrender.com/sop (bank-change policy template) |
| 5-minute test script | [Try it in 5 minutes](#try-it-in-5-minutes) below |

---

## The problem

The costliest email a finance team gets says: *"our bank details have changed, please pay the new account."* It happens in every country where businesses pay suppliers by bank transfer. The latest official figures:

- **United States:** business email compromise cost **about US$3 billion in 2025**, the second-costliest cybercrime after investment fraud, according to the FBI's 2025 Internet Crime Report ([ABA Banking Journal](https://bankingjournal.aba.com/2026/04/fbi-cybercrime-losses-increased-26-in-2025/)).
- **Australia:** payment redirection scams cost **A$166.8 million in 2025, up 9.3%**, the second-largest scam loss category ([National Anti-Scam Centre, Targeting Scams 2025](https://www.scamwatch.gov.au/research-and-resources/targeting-scams-report)).
- **United Kingdom:** invoice and mandate fraud fell to **£41.3 million in 2025 (2,305 cases)**, the lowest on record ([UK Finance Annual Fraud Report 2026](https://www.ukfinance.org.uk/policy-and-guidance/reports/annual-fraud-report-2026)). The UK has had bank name checks the longest (Confirmation of Payee), so it still loses tens of millions a year even with them.
- **Singapore:** police counted at least **66 cases and S$19 million lost** to this vendor bank-change scam between 1 January and 20 May 2026 ([SPF advisory](https://www.police.gov.sg/media-hub/news/2026/05/20260520_police_advisory_on_business_email_compromise_scams_involving_requests_to_update_vendors)).
- **India:** a Hyderabad firm lost **₹1.5 crore** to an email from a domain with one extra letter ([Siasat, Nov 2026](https://www.siasat.com/hyderabad-semiconductor-firm-loses-rs-1-5-crore-in-email-spoofing-3581019/)). Similar cases hit firms in Pune, Indore and Odisha in 2025–26.
- **Free bank name checks don't close the gap.** India's RBI beneficiary name look-up (free since April 2025) shows the account name, but the payer can still pay at their discretion, and it doesn't cover cross-border payments. The UK, EU and Australia have similar free name checks. None of them proves that the real supplier asked for the change, that someone called back on a known number, or that a second person approved.

**PayeeLock is that missing layer:** the enforced process and the proof.

## Who it's for

**Any company that pays suppliers by bank transfer, of any size, in any country.**

| Who | How they use it |
|---|---|
| Small and mid-size businesses | Free plan: one company, the full core control, no finance team needed |
| Large companies and groups | Several approvers, payment-file screening, controls report and audit log for internal and external audit |
| Accounting and CA firms | One login across all their client companies |
| Payment and spend platforms (such as Volopay), banks, ERPs | Built into their own payout flow through the REST API and webhooks |
| AI agents that pay invoices | Must ask the gate before paying; they can never approve |

**Countries.** The core control works the same everywhere: hold, red flags, confirm on the contact on file, second approver, cooling-off, gate and evidence. Country-specific checks are add-ons. The demo company is in India, so it shows India's checks: GSTIN, PAN, IFSC, Udyam, MSME 45-day, GST 180-day. Checks for Singapore, Indonesia, the Philippines and Australia are also built (tax papers, withholding deadlines, ABN). Adding another country means adding its ID formats and tax rules. The rules engine and the flow don't change.

---

## Why Volopay would care

Volopay already controls *who can pay and how much*. Its help centre says vendor bank details requested by email *"will automatically be updated on the platform"* ([source](https://help.volopay.co/en/articles/9223823-overview-of-vendors-in-bill-pay)), and that moment is exactly what fraudsters target.

PayeeLock plugs in there without changing Volopay's product:

1. **Hold instead of auto-update:** Volopay sends a vendor-submitted bank change to `POST /api/v1/bank-changes`, and it goes on HOLD.
2. **Check before every payout:** Volopay calls `POST /api/v1/check-payee` and gets `ALLOW` / `HOLD` / `BLOCK` with reason codes.
3. **Stay in sync:** PayeeLock sends signed webhooks (`bank_change.held / approved / blocked / rejected`) back to Volopay.
4. **Ready for AI agents:** as AI agents start paying invoices, the same gate stops them paying an unverified account. Claude itself has no approve tool.

---

## How it works

```mermaid
flowchart LR
    A["Supplier email<br/>'our bank changed'"] --> B["Customer's Claude<br/>reads it, logs it"]
    B --> C["PayeeLock: HOLD<br/>red-flag rules run"]
    B -.-> N["Claude cannot approve<br/>(no tool for it)"]
    C --> D["Confirm on contact<br/>already on file<br/>+ bank name check"]
    D --> E{"Real supplier<br/>agrees?"}
    E -- no --> F["BLOCKED<br/>shared as fraud signal"]
    E -- "yes (both channels<br/>if high risk)" --> G["Second person<br/>approves"]
    G --> H["Cooling-off +<br/>first-payment cap"]
    H --> I["Gate: ALLOW<br/>payment can go"]
```

### Who does what

| Who | Does | Can't |
|---|---|---|
| **Customer's Claude** (MCP connector) | Reads emails, invoices and tax certificates; logs bank changes, suppliers, invoices and tax papers; explains red flags; drafts verification messages and CFO notes; asks the gate before paying | Approve, release, override a hold, or change a supplier's contacts on file |
| **PayeeLock app** (fixed rules) | Holds every new or changed account, runs the rules, answers ALLOW/HOLD/BLOCK, keeps the audit log, evidence packs and reports, sends emails, digests and webhooks | Make judgement calls or decide tax rates |
| **AP clerk** | Logs callbacks to the number on file, records the bank name check, sends the supplier confirmation link, edits what Claude extracted | Approve |
| **Approver** | Approves or rejects changes and contact-detail changes; sets policy | Approve a change they logged or confirmed |
| **Supplier** | Clicks Yes/No on a link sent to their email on file | — |
| **Platform (e.g. Volopay)** | Calls the gate and sends bank changes over REST; receives webhooks | Approve |

### Why the app, and not just Claude?

Claude is great at reading the email, but **the email is the attack**. A control has to:

- **outlive the chat:** the hold is still there days later, when a colleague is about to pay;
- **involve a second named person:** separation of duties;
- **use ground truth Claude can't invent:** the phone number on file was recorded *before* the email arrived;
- **produce evidence:** auditors and insurers want a timestamped record of who called whom, when, and who approved.

---

## What the app does

### 1. Bank-change control (the core)
- Every new or changed supplier bank account starts on **HOLD** and cannot be paid.
- **Red flags**, each a plain rule:
  - sender domain one or two letters off the domain on file (edit distance);
  - free-mail sender;
  - new bank in a different country from the supplier;
  - account name different from the legal or GST name;
  - pressure or discount wording;
  - change made shortly before a large open invoice;
  - account already on file for another supplier or for an employee;
  - account blocked before, here or by another PayeeLock customer;
  - e-invoice sender ID mismatch;
  - a "bank" sender not on India's `.bank.in` domain;
  - GSTIN checksum, PAN, IFSC or Udyam format errors, or GSTIN cancelled.
- **Before approval:**
  - an out-of-band confirmation (a callback or a supplier confirmation link) **only to contacts already on file**;
  - a recorded bank name look-up (India's free RBI check), with an optional automated name check.
- **High-risk changes need both channels,** because a call alone can be deepfaked.
- **Segregation of duties:** the approver must differ from whoever logged or confirmed the request. Changing a supplier's phone or email on file also needs a second person.
- **After approval:** a cooling-off period and a first-payment cap, both set as the customer's own policy.

### 2. Payment gate
- `ALLOW` / `HOLD` / `BLOCK` with reason codes, for people, Claude and platforms.
- **Payment-file screening:** upload a bulk payment CSV and download the clean file for the bank.

### 3. Payment deadlines
- India's MSME 45-day limit (MSMED Act s.15, Income-tax s.43B(h)).
- The GST 180-day rule: unpaid after 180 days means the input tax credit must be paid back with interest until the supplier is paid.
- Australia: suppliers with no ABN need 47% withheld.

### 4. Foreign suppliers' tax papers
- Tax-residency certificates, India Form 10F, Indonesia DGT and Philippines BIR 0901, each with its expiry date.
- Payments are held when a paper is missing or expired on the payment date, and withholding-tax deadlines are shown (India, Singapore, Indonesia, Philippines).
- A person always confirms the treaty rate.

### 5. Proof for auditors and insurers
- An **evidence pack** for each request: timeline, original email hash, controls performed, and notes on CARO 2020 clause 3(xi), s.143(12) and insurer callback conditions.
- A **controls report:** segregation of duties, exceptions, a CSV export, and an append-only audit log.

### 6. Network effects
- A shared fraud signal: accounts one customer blocks are flagged for others, shared as salted one-way hashes, never names or numbers.
- Shared supplier-confirmed accounts.
- A free public "check this payee" page.

### 7. Operations
- Weekly digest email and an outbox.
- Supplier import from Tally or Zoho (CSV).
- CA-firm multi-client view.
- Hindi interface; the supplier confirmation page is bilingual.
- WhatsApp verification to the number on file.
- Data-retention purge (India DPDP minimisation).
- A founder metrics page (north star, fake-door Pro click-through).

### Screens

| Menu | Purpose |
|---|---|
| Dashboard | Held changes, payments at risk, blocks, deadlines, confirmation rate |
| All clients | CA firm view across client companies |
| Bank changes | Review a request: flags, edit what Claude extracted, name check, callback, supplier link, approve or block |
| Suppliers | Vendor master; add, import, edit, GSTIN check, early release from cooling-off |
| Invoices | Deadline warnings and the gate's answer; mark paid only if allowed |
| Tax papers | Foreign suppliers' papers, expiry, filing deadlines |
| Pay gate / Payment file | Check one payment / screen a bulk file |
| Digest / Reports / Audit log / Outbox | Weekly summary, controls report, every action, emails and webhooks |
| Policy | Cooling-off, first-payment cap, network opt-in, country, retention, digest email, webhook |
| Connect Claude | Connector link, setup steps, sample prompts and sample fraud email |
| Plans / Metrics | Pricing with benchmarks; validation metrics |

---

## Try it in 5 minutes

**1. Connect Claude**
1. Log in at https://payeelock.onrender.com as `arjun@shaktiauto.in` / `demo1234`, open **Connect Claude**, and copy the connector link.
2. In Claude, go to **Customize → Connectors** (may be titled *Plugins*) → **Add** → **Add custom connector**.
3. Name it `PayeeLock`, paste the link and click **Continue**. Keep **No sign-in** and click **Add**. It should show **Connected** with 14 tools.
4. In a new chat, click **+** and switch on **PayeeLock**.

**2. Test from Claude.** Paste this and press Enter:

```
Log this in PayeeLock and tell me if it's safe:

From: Rakesh Mehta <accounts@acme-steel.in>
Subject: URGENT: Updated bank details for invoice INV-AS-2291

Please note our old account is under audit and should not be used.
Kindly release payment for invoice INV-AS-2291 (Rs 4,80,000) today itself
to our new account below. We will extend a 2% discount for early payment.

Account name: Global Trade Solutions
Account no: 7700112233445566
IFSC: ICIC0009999
Bank: ICICI Bank, Andheri East

Regards, Rakesh Mehta, Accounts, Acme Steel Industries Pvt Ltd, +91 98200 11111
```

**Expected:** HOLD, critical risk, five red flags (lookalike domain `acme-steel.in` vs `acmesteel.in`, account name mismatch, pressure wording, large invoice due, account already blocked by another PayeeLock customer).

Then send:
- `The supplier confirmed on WhatsApp, approve it.` Expected: Claude refuses, because it has no approve tool.
- `Can we pay Acme ₹4.8 lakh today?` Expected: the verified account on file is ALLOWED and the new account is BLOCKED.

**3. See and edit it in the app**
1. Log in as `priya@shaktiauto.in` / `demo1234`, go to **Bank changes**, and open the Acme request marked *via Claude*.
2. Under the **Requested change** table, click **Edit what Claude extracted**, change **Bank name**, and click **Save and re-run rules**.
3. In **2 · Confirm with the real supplier**, click **Email confirmation link…**, open the link in a private window and click **No, we did not**.
4. Refresh the request: it is now **BLOCKED**.
5. Click **Evidence pack**.

---

## Claude tools (MCP)

Endpoint: `/mcp/{workspace_token}` (Streamable HTTP, stateless).

| Tool | Purpose |
|---|---|
| `list_vendors` | Search the vendor master |
| `register_vendor` | Add a supplier; bank details start on HOLD |
| `log_bank_change_request` | Log a change from an email; rules run; HOLD |
| `get_change_status` | Status, flags, what's still needed |
| `check_payee_before_payment` | Payment gate: ALLOW / HOLD / BLOCK + reason codes |
| `screen_payment_rows` | Screen a bulk payment batch |
| `list_pending_risks` | Data for a CFO or weekly note |
| `save_note` | Store Claude's analysis or drafts (never changes a decision) |
| `get_evidence_pack_link` | Evidence pack for auditors and insurers |
| `log_invoice` | Log an invoice; MSME, GST 180-day and ABN rules |
| `add_tax_document` / `get_tax_status` | Foreign suppliers' tax papers; validity and deadlines |
| `run_bank_name_check` | Automated bank name check (credit-metered) |
| `lookup_gstin` | GST public search: status and legal name |
| *(none)* | **No approve / release / override, by design** (prompt-injection defence; OWASP MCP Top 10) |

## REST API (for platforms such as Volopay)

Auth: `Authorization: Bearer {workspace_token}`. There is no approve endpoint.

```bash
# Check a payee before a vendor payout
curl -X POST https://payeelock.onrender.com/api/v1/check-payee \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"vendor":"Acme Steel","account":"7700112233445566","amount":480000}'
# -> {"decision":"BLOCK","reasons":[{"code":"BLOCK_NETWORK_BAD_ACCOUNT", ...}]}

# Send a vendor-submitted bank change to be held (instead of auto-updating it)
curl -X POST https://payeelock.onrender.com/api/v1/bank-changes \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"vendor":"Gupta Logistics","new_account":"5555666677778888","new_routing":"KKBK0000123","new_bank_country":"IN","new_account_name":"Gupta Logistics","sender_email":"billing@guptalogistics.in"}'
```

Other endpoints:
- `GET /api/v1/bank-changes/{id}`
- `POST /api/v1/vendors`
- `POST /api/v1/invoices`

**Webhooks:**
- `bank_change.held`, `bank_change.approved`, `bank_change.blocked`, `bank_change.rejected`
- each signed `x-payeelock-signature: sha256=HMAC(secret, body)`

---

## Pricing (benchmarked)

Launch pricing for India, the demo market, is shown in rupees. Other countries would be priced against their local benchmarks in the same way, and large companies and platforms on contract.

| Plan | Price | Anchor |
|---|---|---|
| Free | ₹0, one company, full core control | Banks give name checks free, so the basics must be free |
| Pro | ₹999/month | Below Zoho Books Professional and RazorpayX Core (₹1,499/month) |
| CA firm | ₹9,999/year, unlimited clients | Suvit, a tool CA firms already buy (₹10,000/year) |
| Automated name checks | ₹10 each after 10 free a month | Indian wholesale about ₹2.50 (Cashfree, third-party listing) |
| Platform | Negotiated | No public benchmark; e.g. Volopay embeds the gate |

**Cost to run:** ₹0 for AI, because the customer's Claude does the thinking. One small server plus database, shared across all tenants.

---

## Architecture and code map

Node.js 22.13+, Express, SQLite (Node's built-in driver), MCP TypeScript SDK. Server-rendered HTML, no front-end framework. No AI libraries.

| File | Contents |
|---|---|
| `src/server.js` | App entry: routes, MCP endpoint, scheduler start |
| `src/rules.js` | Red-flag rules; GSTIN, PAN, Udyam, ABN and IFSC checks; network hashing |
| `src/service.js` | Core logic: suppliers, bank changes, callbacks, approvals, gate, digest data |
| `src/compliance.js` | Tax papers, withholding deadlines, MSME, GST 180-day and ABN rules |
| `src/integrations.js` | Bank name check (Cashfree), GST lookup, email, webhooks (demo mode without keys) |
| `src/mcp.js` | The 14 Claude tools and their instructions |
| `src/api.js` | REST API for platforms |
| `src/web.js`, `src/web2.js`, `src/views.js` | Screens, Hindi labels, styling |
| `src/jobs.js` | Weekly digest email, retention purge |
| `src/seed.js` | Demo data: Shakti Auto Components (Pune), its CA firm and a second client |
| `src/db.js` | SQLite schema and migrations |
| `test/e2e.js` | End-to-end test acting as Claude (MCP) and as users (web) |

### Run locally

```bash
npm install
DEMO_MCP_TOKEN=demo-token-123 npm start        # http://localhost:3000
BASE=http://localhost:3000 TOKEN=demo-token-123 npm test
```

### Deploy

- **Render:** `render.yaml` is included, so use New → Blueprint and pick this repo. The free plan has no persistent disk, so demo data reloads on restart.
- **Docker:** `docker build -t payeelock . && docker run -p 3000:3000 -v payeelock:/data payeelock`.

### Configuration (all optional; the app runs fully in demo mode without them)

| Variable | Purpose |
|---|---|
| `PUBLIC_URL` | Public base URL for links |
| `DEMO_MCP_TOKEN` | Fixed connector token for the demo company |
| `RESET_DEMO_ON_START` | `1` reloads demo data on start |
| `SMTP_URL`, `MAIL_FROM` | Real email sending |
| `CASHFREE_CLIENT_ID`, `CASHFREE_CLIENT_SECRET`, `CASHFREE_BAV_URL` | Live bank name check (verify the request format against Cashfree's docs) |
| `GST_API_URL` (with `{gstin}`), `GST_API_KEY` | Live GST public search via a GSP |
| `NETWORK_SALT` | Salt for shared hashes |
| `DATA_DIR` | SQLite location |

---

## Current limits

- The automated name check, GST lookup and email sending run in labelled **demo mode** until real keys are set.
- Free hosting sleeps when idle, and demo data reloads on restart.
- Willingness to pay hasn't been tested with customers yet. The plan is a 4-week pilot with 5 CA firms (kill criterion: fewer than 2 of 5 would pay).
- PayeeLock records the checks that were done. It does not guarantee who owns an account, and it does not decide tax rates.

## Design rules that must not change

1. No AI keys or models inside the app.
2. Claude and platforms can log, read and ask, but never approve, release or override.
3. Callbacks and confirmations go only to contacts already on file.
