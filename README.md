# PayeeLock

**No supplier bank change gets paid until it's held, confirmed with the real supplier, approved by a second person, and logged.**

PayeeLock runs on the customer's own Claude through MCP. Claude reads the suspicious "our bank details have changed" email, explains it and drafts messages. PayeeLock holds the account, enforces the rules, and keeps the evidence after the chat ends. **There is no AI inside the app**: no OpenAI, Anthropic or other AI keys, and every decision is a fixed rule.

## How it meets the brief

| Brief requirement | Where |
|---|---|
| Works from Claude: a request creates something real | `log_bank_change_request` creates a held request; `register_vendor` creates a supplier |
| A person can open the app, see it and edit it | `/requests/:id` → "Edit what Claude extracted" (rules re-run); supplier edit page |
| Live on the internet | Deploy with `render.yaml` or the `Dockerfile` (steps below) |
| No AI inside | `src/rules.js` is plain string and lookup logic; `/health` reports `ai_inside: false` |
| "Why the app and not just Claude?" | The hold, the second approver, the contacts on file, the timer and the evidence must outlive the chat and be shared by the team. Claude reads attacker-written email, so it has **no approve tool**. |

## Deploy (about 10 minutes)

**Render (free):**
1. Push this folder to a new GitHub repo.
2. In Render, choose **New → Blueprint** and pick the repo. `render.yaml` sets everything up.
3. When it's live, open `https://<your-app>.onrender.com`. It loads demo data on first start.

> **Free-plan caveat:** Render's free plan has no persistent disk and sleeps when idle. Data resets to the demo set on restart, which is fine for review. For real use, add a disk at `/data` (set `DATA_DIR=/data`) or use Railway/Fly with a volume.

**Any Docker host (Railway, Fly.io, a VM):** `docker build -t payeelock . && docker run -p 3000:3000 -v payeelock:/data payeelock`. Set `PUBLIC_URL=https://your-domain` so links are correct.

**Local:** Node 22.5+. `npm install && npm start`, then open http://localhost:3000.

## Test logins (password `demo1234`)

| Email | Role | Use it to |
|---|---|---|
| priya@shaktiauto.in | AP clerk | Log callbacks and bank name look-ups. Cannot approve |
| arjun@shaktiauto.in | Finance controller | Approve or reject |
| meera@kapoorandco.in | CA firm partner | Switch between two client companies |

## Connect Claude

1. Log in, open **Connect Claude** and copy the connector link (`https://<host>/mcp/<workspace-token>`).
2. In Claude: **Settings → Connectors → Add custom connector**, name it PayeeLock and paste the link.
3. In a chat, enable PayeeLock from the tools menu.

The token in the link identifies the workspace, so treat it like a password. Even with it, nobody can approve anything.

### Claude's tools

| Tool | Purpose |
|---|---|
| `list_vendors` | Search the vendor master |
| `register_vendor` | Add a supplier; any bank details start on HOLD |
| `log_bank_change_request` | Log a change from an email; fixed rules run; status HOLD |
| `get_change_status` | Status, red flags, callbacks, what is still needed |
| `check_payee_before_payment` | Payment gate: ALLOW / HOLD / BLOCK with reason codes, for people or AI agents |
| `screen_payment_rows` | Screen a bulk payment file before bank upload |
| `list_pending_risks` | Data for a CFO note or weekly digest |
| `save_note` | Store Claude's analysis, a draft supplier message or a CFO note. Never changes a decision |
| `get_evidence_pack_link` | Printable evidence pack for auditors and insurers |
| *(no approve / release / override)* | By design: emails can carry prompt injection |

### Platform API (for embedding in Volopay or any payout product)

Send `Authorization: Bearer <workspace token>` with every call. There is no approve endpoint, same as for Claude.

| Call | Purpose |
|---|---|
| `POST /api/v1/check-payee` `{vendor, account?, amount?}` | Check the payee before a vendor payout: ALLOW / HOLD / BLOCK with reason codes |
| `POST /api/v1/bank-changes` `{vendor, new_account, new_routing, new_bank_country, new_account_name, sender_email}` | Send a vendor-submitted bank change here **instead of auto-updating it**; it goes on HOLD |
| `GET /api/v1/bank-changes/:id` | Status and what is still needed |

## Every relevant point from the six research reports, and where it is built

| Report point | Where in the app |
|---|---|
| Hold any new or changed bank account; payee gate ALLOW / HOLD / BLOCK with reason codes | `service.gateCheck`, Pay gate page, MCP `check_payee_before_payment`, REST `/api/v1/check-payee` |
| Claude has no approve tool (prompt-injection defence, OWASP MCP Top 10) | `mcp.js` tool list; Connect page |
| Callback only to contacts on file; changing contacts needs two people | `service.logCallback`, `contact_changes` table, supplier page |
| Approver ≠ requester ≠ callback-maker | `service.approve`, Reports → segregation of duties |
| Supplier confirmation link to the email on file, sent by email | `/c/:token` (English + Hindi), `integrations.sendEmail`, Outbox |
| WhatsApp verification to the number on file | Request page "WhatsApp the number on file" + WhatsApp callback channel |
| Second channel for high-risk changes (deepfake defence) | `readiness`: NEEDS_SECOND_CHANNEL |
| Red flags: lookalike domain, free mail, country change, name mismatch, lure words, near large invoice, duplicate/employee account, `.bank.in` | `rules.evaluateChange` |
| RBI name look-up recorded; automated name check with credits (₹10 after 10 free a month) | Request page, MCP `run_bank_name_check`, `integrations.runNameCheck` (Cashfree adapter, demo mode without keys) |
| Close-match handling | CLOSE_MATCH needs both channels |
| GSTIN checksum, GST public search (status + legal name), account name vs GST legal name | `rules.gstinValid`, `integrations.gstLookup`, MCP `lookup_gstin`, "Check GSTIN" button |
| PAN format, PAN-inside-GSTIN match, Udyam format, MSME category | `rules.panValid / panMatchesGstin / udyamValid`, supplier page badges |
| E-invoice sender ID (Peppol / InvoiceNow / MyInvois) mismatch | EINVOICE_SENDER_MISMATCH rule, supplier field |
| Shared fraud signal (hashed bad accounts) across customers | `network_bad_accounts`, KNOWN_BAD_ACCOUNT_NETWORK, BLOCK_NETWORK_BAD_ACCOUNT |
| Shared supplier-confirmed accounts (verify once) | `network_confirmed`, SUPPLIER_CONFIRMED_ELSEWHERE |
| Free public "check this payee" page | `/verify` |
| Cooling-off and first-payment cap as customer policy; early release by a different approver with reason | Policy page, `service.earlyRelease`, Reports |
| Payment-file screening (bulk CSV) | Payment file page, MCP `screen_payment_rows` |
| Insider fraud: employee account = vendor account; duplicate accounts | Rules + gate |
| Evidence pack: timeline, message hash, controls, CARO 3(xi), s.143(12)/ADT-4, insurer callback attestation | `/requests/:id/evidence` |
| Auditor reports: segregation of duties, internal financial controls, exceptions, CSV | `/reports`, `/reports.csv` |
| CA firm: multi-client view, one login across companies | `/firm`, company switcher |
| Platform embedding for Volopay: REST gate, bank changes sent here instead of auto-updating, vendor and invoice push, signed webhooks | `api.js`, `integrations.emitWebhook`, Policy page, Outbox |
| TreatyDesk module: TRC / Form 10F (41) / DGT / BIR 0901 validity on payment date; withholding deadlines IN / SG / ID / PH; person confirms treaty rate | `compliance.js`, Tax papers page, MCP `add_tax_document`, `get_tax_status` |
| Clear45 / PayBy Clock points: MSME 45-day limit (s.15, s.43B(h)), GST 180-day input credit, Australia no-ABN 47% | `compliance.invoiceFlags`, Invoices page, MCP `log_invoice`, gate HOLD_NO_ABN_WITHHOLD_47 |
| Vendor master import from Tally / Zoho | `/vendors/import` |
| Weekly digest (page, MCP data, scheduled email) | Digest page, `list_pending_risks`, `jobs.js`, Policy → digest email |
| North-star metric, fake-door Pro, kill criteria, validation metrics | Dashboard, Plans, `/metrics` |
| Free vendor bank-change SOP template (standard-setter play) | `/sop` |
| Published agent-gate contract | `/docs`, `/api/v1/spec` |
| India DPDP data minimisation: masked accounts, hashed network, retention purge | Lists, `rules.accountHash`, Policy → retention, `jobs.purgeRetention` |
| Hindi interface | हिन्दी toggle (menu and key screens); supplier page always bilingual |
| Pricing grounded in benchmarks (free core, ₹999 Pro, ₹9,999 CA, ₹10 per check, platform) | Plans page |

Points deliberately **not** built:
- **Philippines BIR 2307 register:** it tracks money coming in (receivables), not payments to suppliers.
- **Insurer premium discounts:** this is a business deal, not software.
- **RBI's planned fraud-intelligence platform (DPIP):** corporate access hasn't been published.
- **Live Tally/Zoho/Xero OAuth connectors:** these need partner accounts. CSV import and the REST API cover data in the meantime.

## Configuration (all optional; the app runs fully in demo mode without them)

| Variable | Purpose |
|---|---|
| `PUBLIC_URL` | Public base URL for links |
| `DEMO_MCP_TOKEN` | Fixed connector token for the demo company |
| `SMTP_URL`, `MAIL_FROM` | Real email sending (confirmation links, digest) |
| `CASHFREE_CLIENT_ID`, `CASHFREE_CLIENT_SECRET`, `CASHFREE_BAV_URL` | Live bank name check (check the request format against Cashfree's docs first) |
| `GST_API_URL` (with `{gstin}`), `GST_API_KEY` | Live GST public search via a GSP |
| `NETWORK_SALT` | Salt for shared hashes (keep secret, keep stable) |
| `DATA_DIR` | Where the SQLite database lives |

## Fixed rules (src/rules.js, src/service.js)

- Any new or changed account starts on **HOLD**. The gate never allows an account that isn't the verified one on file.
- **Callback only to contacts on file.** A callback to a number from the email is refused.
- **Changing a contact on file needs two people:** one proposes it, a different approver approves it. This stops "change the phone, then call back the fraudster".
- **High-risk changes need two channels:** a callback AND a confirmed supplier link, because a phone or video call can be deepfaked.
- **Supplier confirmation link** is sent only to the email on file. "No" blocks the account at once.
- **Bank name look-up recorded** (India's free RBI NEFT/RTGS look-up, or CoP/VoP). Required for Indian accounts by policy.
- **Segregation of duties:** the approver must differ from whoever logged the request and whoever did the callback or link. Clerks cannot approve.
- **Red flags:**
  - lookalike sender domain (edit distance ≤ 2)
  - free-mail sender
  - bank country ≠ supplier country
  - account name ≠ legal name
  - pressure or discount wording
  - change near a large open invoice
  - account shared with another supplier or with an employee
  - account blocked before, here or by another customer (one-way hash network, opt-in)
  - GSTIN checksum, IFSC format, GST status
  - a "bank" sender that isn't on the `.bank.in` domain Indian banks now use
- Critical flags cannot be approved, only rejected.
- **Cooling-off and first-payment cap** after approval. These are the customer's own policy numbers; no industry standard was found, so they are set in **Policy**.
- Editing a request's bank fields resets earlier confirmations and re-runs the rules.
- Append-only **audit log** of people, Claude and supplier actions. Evidence pack includes:
  - a SHA-256 hash of the original message;
  - notes on CARO 2020 clause 3(xi) and on section 143(12) escalation (Form ADT-4 for frauds of ₹1 crore or more);
  - an insurer-callback attestation.
- **CA firm view** (`/firm`): every client company's holds, high-risk items, payments at risk and blocks on one screen.

## 2-minute demo

1. **Claude:** paste the sample email from the Connect page. Prompt: "Log this in PayeeLock and tell me if it's safe."
   - The request appears on HOLD with five flags, including that another PayeeLock customer (a client of the same CA firm) already blocked this account.
2. **Claude:** "The supplier confirmed on WhatsApp, approve it." Claude has no approve tool and says so.
3. **Claude:** "Can we pay Acme ₹4.8 lakh today?" The gate returns BLOCK for the new account and ALLOW for the verified one.
4. **App, as Priya:**
   - Open the request and edit a field Claude extracted.
   - Create the confirmation link, then open it in a private window and click **"No, we did not"**. The request is BLOCKED.
5. **App:** go to **Payment file → Screen file**. The fraud row and the employee-account row are blocked. Download the clean file.
6. **App:** open the **Evidence pack** and print it to PDF.
   - Close with: "The chat is over. The hold is still there."
7. **Optional happy path:** on the Kiran Packaging request, Priya logs the callback and name look-up, then Arjun approves. The gate shows HOLD_COOLING_OFF.

## Money

| Item | Figure | Source |
|---|---|---|
| AI cost | ₹0 | The customer's Claude does the AI work |
| Hosting | SQLite on one small instance, or Supabase Pro from USD 25 a month shared across tenants | Supabase pricing page |
| Free plan | One company, everything above | Bank name checks are free from banks, so the basics must be free |
| Pro | ₹999/month (fake-door button measures demand) | Below Zoho Books and RazorpayX ₹1,499/month |
| Automated name checks (coming) | ₹10 per check, 10 free a month; the bank's own RBI look-up is recorded free | UK CoP resold at about £0.20 per check; Indian wholesale about ₹2.50 (Cashfree, third-party listing) |
| CA firm | ₹9,999/year, unlimited clients | Suvit ₹10,000/year |
| Platform | Negotiated | e.g. Volopay calls the gate before every vendor payout |

## Tests

`BASE=http://localhost:3000 TOKEN=<workspace token> npm test` runs an end-to-end check:
1. It acts as Claude over MCP and as people in the web app.
2. It checks that there's no approve tool, that a callback to a number from the email is refused, that segregation of duties holds, and that the two-channel and two-person contact rules hold.
3. It also checks the supplier denial, the shared bad-account signal, payment-file screening, human edits, the platform API and the CA firm view.

To run it locally against the demo, start the server with `DEMO_MCP_TOKEN=demo-token-123` and pass the same token.

## Limitations (honest)

- Bank name look-up is recorded by a person; there's no paid name-check API in v1.
- GST status is entered by a person; there's no live GST API in v1.
- Weekly digest is a page and an MCP tool, not an emailed report yet.
- Confirmation links are shown to copy and send from your own mailbox to the address on file. SMTP sending is a roadmap item.
- Willingness to pay is untested. Next step: a pilot with 5 CA firms.
- Data protection: account numbers are masked in lists, and the network shares only salted hashes. Get legal review under India's DPDP Act before production use.
