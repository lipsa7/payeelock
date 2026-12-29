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
| New safeguards and the evidence behind them | [Safeguards](#8-safeguards-added-december-2026) · [What works worldwide](#what-works-worldwide-and-how-payeelock-uses-it) |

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

## What works worldwide, and how PayeeLock uses it

The measures with the strongest measured results check the *receiving* account before money moves, using shared warnings and a deliberate pause. Each figure below was checked at the linked source in December 2026. Most are published by the organisation that runs the scheme, not by an independent auditor.

| What was found | Source | What PayeeLock does with it |
|---|---|---|
| **Australia:** at one bank, customers dropped more than **570,000 payments** after a "no match" name warning | [eCommerceNews, Jul 2026](https://ecommercenews.com.au/story/confirmation-of-payee-passes-150-million-checks-in-year) | Match / close match / no match, each with its own rule |
| **India:** banks declined **₹38,822 crore** of transactions using the shared Suspect Registry of fraud-linked accounts, up to 30 Nov 2026. A declined payment is not proven fraud | [Elets eGov, quoting the Home Ministry, Dec 2026](https://egov.eletsonline.com/2026/12/i4c-cyber-fraud-mitigation-centre/) | Records account warnings from banks and registries, then holds or blocks |
| **India:** a government risk rating for *phone numbers* prevented **₹5,043.73 crore** of suspected fraud by Aug 2026 | [Governance Now, Sep 2026](https://www.governancenow.com/news/regular-story/5000-crore-saved-from-suspected-financial-fraud) | A risky phone number on file makes the bank change high-risk |
| **United Kingdom:** making the sending and receiving banks refund victims cut these scam losses over Faster Payments by about **21% (£73 million a year)**. It mainly protects consumers, not most businesses | [Regulation Tomorrow, Jul 2026](https://www.regulationtomorrow.com/2026/07/payment-fraud-falls-by-73m-following-psr-reimbursement-scheme/) | Businesses must rely on their own controls, which is what PayeeLock provides |
| **Brazil:** the original Pix return process got back only **9.3%** of disputed money on average in 2025 | [Central Bank of Brazil, Oct 2025](https://www.bcb.gov.br/content/estabilidadefinanceira/pix/MED/MED_2-0_Circuito_Pix-Dia_1.pdf) | Prevention first, plus a recall playbook, because speed is what you can control |
| **Finance teams:** a callback to a number already on record is rated "very effective" by **65%** of users. Passcodes known only to both sides are rated so by **54%**, but only **42%** use them | [AFP survey, 2025](https://7185359.fs1.hubspotusercontent-na1.net/hubfs/7185359/Research%20Surveys/SURVEYS/2025%20Payments%20Fraud%20and%20Control%20Survey%20Report%20Comprehensive.pdf) | Callbacks to the number on file, plus a supplier passcode |
| **Hong Kong:** about **HK$200 million** was lost after a video meeting that police believe was a pre-recorded deepfake (AI-faked video) | [Hong Kong Government, Jun 2024](https://www.info.gov.hk/gia/general/202406/26/P2024062600192.htm) | Challenge questions, and no approval during a call the requester started |
| **FBI advice** on AI-faked voices: agree a secret word, hang up, and call back on a number you found yourself | [FBI, Dec 2024](https://www.ic3.gov/PSA/2024/PSA241203) | The callback rules follow this |
| **Internal fraud (2,402 cases):** regular automated data checks go with a **53%** lower typical loss | [CFO Brew, on the ACFE 2026 report](https://www.cfobrew.com/stories/employees-are-your-best-defense-in-the-fight-against-fraud) | Weekly review of the whole supplier list, and a fraud-report form that allows no name |

### More evidence, country by country

Checked at the linked source in December 2026, except where marked.

| Where | What was found | What PayeeLock takes from it |
|---|---|---|
| **Australia:** fraud exchange (AFCX) | 112 members recovered **A$151.3 million** in the year to August 2026 and act on a case in 21 minutes on average. Its own figures ([AFCX](https://afcx.com.au/solutions/)) | Recall steps name this route; speed is measured |
| **Australia:** name checks | More than 150 million checks in the first year. Businesses also use them to re-check old supplier records ([AP+](https://www.auspayplus.com.au/?p=8854)) | Regular re-check of existing suppliers |
| **Malaysia:** National Fraud Portal | Time to trace money fell 75%, to 30 minutes, and frozen funds rose 28% ([The Sun](https://thesun.my/?p=207417)). Payment-pattern analysis has flagged more than 1,600 suspicious accounts ([central bank](https://www.bnm.gov.my/news/governors-special-address-at-the-16th-international-conference-on-financial-crime-and-counter-terrorism-financing-ifctf-2026/)) | Looks for links between suppliers and employees, not only single records |
| **Singapore:** limits on people and firms that pass on stolen money | 1,423 people, 1,439 phone-line holders and **53 companies** restricted by 30 June 2026 ([Police brief, Annex F](https://www.police.gov.sg/-/media/SPF/Media-Room/Statistics/Mid-Year-Scam-and-Cybercrime-Brief-2026/Mid-Year-Scam-and-Cybercrime-Brief-2026.pdf)) | A real company can still be a front, so newly formed companies are flagged |
| **Singapore:** COSMIC, where banks share warnings | Banks closed "a significant number" of suspicious accounts; no numbers given ([MAS](https://www.mas.gov.sg/news/parliamentary-replies/2026/oral-reply-to-cosmic)) | Model for the blocklist rules: evidence first, and a way to correct mistakes |
| **Hong Kong:** warnings from the police list | More than 24,000 alerts in July to September 2024 ([HKMA, in Chinese](https://www.hkma.gov.hk/chi/news-and-media/press-releases/2024/12/20241205-4/)) | A list misses brand-new accounts, so new accounts are flagged too |
| **India:** MuleHunter.AI, which finds accounts that pass on stolen money | Running in 31 banks ([RMA India](https://rmaindia.org/mulehunter-ai-rbis-ai-fraud-detection-system-now-live-across-31-banks/)) | Use such warnings through a bank; do not build a copy |
| **United Kingdom:** slowing risky payments | Banks may hold a payment for up to 4 business days if they reasonably suspect fraud, since 30 October 2024 ([FCA](https://fca.org.uk/publication/finalised-guidance/fg24-6.pdf)) | Pause only where risk is higher: new or changed payees |
| **United Kingdom:** Mastercard risk score | TSB bank detected 20% more of these scams. Company claim ([Coinspeaker](https://www.coinspeaker.com/mastercard-ai-fraud-detection-tool-banks/amp)) | Can be recorded as a risk signal through a bank |
| **Cross-border:** iPiD | Convera says failed payments and support queries roughly halved and match rates are above 92%. Company claim ([Convera](https://convera.com/blog/cross-border-payments/verification-of-payee-closing-the-cross-border-trust-gap/)) | A candidate for live foreign checks |
| **Cross-border:** Swift Payment Pre-validation | Lets a bank confirm account details with the receiving bank before paying ([Swift](https://www.swift.com/products/payment-pre-validation)). No fraud result has been published, according to our research report | Its answer codes are used in the foreign-account check |
| **Insurers:** Coalition | Payment-transfer fraud was 27% of its 2025 claims ([Coalition](https://www.coalitioninc.com/announcements/2026-cyber-claims-report)). In 20% of these cases false instructions went **straight to the bank** ([Coalition](https://www.coalitioninc.com/blog/cyber-insurance/2026-cyber-claims-report)) | The policy template tells you to agree a call-back with your own bank |
| **AI agents** | Google gave its agent-payment standard, built on signed proof of what the user allowed, to the FIDO Alliance ([FIDO](https://fidoalliance.org/building-the-trust-layer-for-agentic-payments-with-ap2-and-verifiable-intent/)) | A person approves payee, agent and amount first |

### What the refund rules mean for a business

- **UK:** refunds mainly protect consumers, very small firms and charities. *(From our research report; confirm for your firm.)*
- **Singapore:** the shared-responsibility rules cover phishing with unauthorised transactions, not transfers the victim makes themselves ([Fintech News Singapore](https://fintechnews.sg/137029/security/singapore-investment-scam-shared-responsibility-framework/)). A supplier-fraud payment is normally the second kind.
- **United States:** the Nacha rule adds a duty to watch for fraud. It does not promise a refund.
- **So:** mid-sized and large companies need their own controls, clear contracts with banks and platforms, and insurance. Check whether your policy requires a call-back.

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

**What Volopay could do next, in order:**
1. Stop updating vendor bank details automatically from email or the vendor portal, and hold and verify every new or changed account first.
2. Add name checks in each market, when a vendor is added and again for existing vendors: Confirmation of Payee in Australia, bank account validation in India.
3. Add checks on foreign accounts (Swift Payment Pre-validation or iPiD) for multi-currency payouts.
4. Prepare for new rules. Refund schemes mostly protect consumers, so business customers need controls and clear contracts more than refund promises.
5. Screen its own new customers for shell companies that could be used to pass on stolen money.
6. Require a person's approval before an AI agent pays any new payee.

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
- **Judged again at approval:** the red-flag rules re-run at the moment of approval, so a warning that arrived after the request was logged still counts.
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

### 8. Safeguards (added December 2026)

**Confirmation that a faked voice or video cannot pass**
- A **supplier passcode**, stored only as a one-way code. The supplier says it on the callback. It cannot be set or replaced while a bank change is on hold, and it is never accepted in writing or through Claude.
- **Challenge questions** built from your own records (last invoice, current account) and past dealings. High-risk changes need a phone call with at least 2 correct answers.
- A wrong passcode or answer is logged, does not count as a confirmation, and raises the risk.
- A call **the requester started** never counts, and the approver must confirm they are not approving during a call, chat or meeting the requester started.

**Changes to a supplier's phone or email**
- Need confirmation through the **old** contact and a **second channel**, then approval by someone who neither proposed nor confirmed the change.
- The new contact waits (24 hours by default) before it can confirm a bank change.
- A bank change within 30 days of a contact change is flagged as high-risk.

**Name checks at home and abroad**
- Close matches need both a call and the supplier link, and the approver must write why they accept it.
- A "closed or not found" account cannot be approved.
- For foreign accounts, a person records the answer from the supplier's bank using Swift's codes (match, close match, no match, cannot say), including "waiting", because answers can take time.
- **While the bank abroad has not answered, the change stays on hold.** PayeeLock asks the bank or provider by email "is the answer available yet?", every 12 hours by default and up to 14 times. The question can only go to the bank or provider, not to the supplier, the sender or a free email address.
- The bank answers on a secure page: not yet, match, close match, no match, incomplete details, or cannot share. **The reply does not release anything by itself:** a person checks and records it, and the normal approval still follows.
- If the bank refuses or cannot say, the change needs both a call and the supplier link.

**Two approvers for large amounts**
- Set an amount in Policy. If the supplier's open invoices or the amount in the message reach it, a second, different approver must also approve. Off by default.

**Outside warnings**
- Record account and phone warnings from your bank, a fraud registry or the police, or have a partner send them through the API. Very high blocks payment; high holds it. Warnings expire, and removing one needs a different person and a reason.
- Flags for a bank account opened in the last 90 days and a company formed in the last 180 days, because new accounts are not yet on any blocklist.

**Fair rules for the shared blocklist**
- An account is shared only if the real supplier denied the change, or an approver blocked it with a written reason and a high or critical flag. Entries expire after 12 months.
- Anyone can ask for a correction at `/dispute`. The block stays until a different person reviews it, so a fraudster cannot lift it by complaining.

**Fraud reports and getting money back**
- Anyone can report, with or without a name. The app gives the recall steps for India, Australia, the UK, the US and Brazil, writes the recall letter to the bank, and records the time of each step.
- Further payments to the reported account are held.

**Supplier-list review**
- A weekly check finds accounts due for a re-check, unused suppliers, and bank, phone, email or PAN details shared between suppliers or with an employee. A failed re-check holds payments.

**Payments started by AI agents**
- For a new or changed payee, a person must first approve that payee, agent and maximum amount. Each approval works once, expires, and is sealed so that later edits are detected. The agent's name is logged.

**Results and compliance**
- **Results page:** verification coverage, time to verify, share of holds that were fraud, fraud caught before payment, money recovered, time to recall and detection lag.
- **Public benchmark** at `/benchmark`: published only once 5 companies opt in, so none can be identified.
- **Compliance records** with a signed annual review:
  - United States: [Nacha fraud-monitoring rule](https://www.nacha.org/rules/risk-management-topics-fraud-monitoring-phase-2), which since 19 June 2026 covers every business that sends ACH payments.
  - European Union: [account-name check in all currencies](https://www.stibbe.com/publications-and-insights/what-changes-now-that-parliament-has-adopted-psd3-and-the-psr), approved by Parliament on 15 December 2026 and due 27 months after the law takes effect.
  - Australia: [Scams Prevention Framework](https://www.itnews.com.au/news/gov-delays-scam-prevention-framework-by-three-months-631224), now starting on 1 July 2027 (moved from 31 March 2027).

The 12-hour, 14-question, 24-hour, 30-day, 90-day, 180-day, 2-question, 5-company and 12-month limits are PayeeLock's own choices, not an industry standard.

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
| Safeguards | Fraud reports, supplier review, risk signals, shared blocklist, AI agent payments, results, compliance |
| Policy | Two-approver amount, follow-up interval for banks abroad, contact-change wait, re-check period, foreign-account check, benchmark opt-in, cooling-off, first-payment cap, network opt-in, country, retention, digest email, webhook |
| Connect Claude | Connector link, setup steps, sample prompts and sample fraud email |
| Plans / Metrics | Plan options; validation metrics |

---

## Try it in 5 minutes

**1. Connect Claude**
1. Log in at https://payeelock.onrender.com as `arjun@shaktiauto.in` / `demo1234`, open **Connect Claude**, and copy the connector link.
2. In Claude, go to **Customize → Connectors** (may be titled *Plugins*) → **Add** → **Add custom connector**.
3. Name it `PayeeLock`, paste the link and click **Continue**. Keep **No sign-in** and click **Add**. It should show **Connected** with 17 tools.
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

**4. Try the safeguards**
1. As Priya, open **Suppliers → Sai Castings → Propose a bank change** and log any new account.
2. Log a callback as confirmed, choosing "They called or messaged us". It is refused.
3. Choose "We did" with a wrong passcode. It is refused, logged, and the risk rises to high. The demo passcode is `blue river 47`.
4. Open **Safeguards → Fraud reports**, report a payment as sent, and see the recall steps and letter.
5. Open **Safeguards → Supplier review**. Gupta Logistics is due for a re-check.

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
| `report_suspected_fraud` | Record a fraud report; returns recall steps and a letter |
| `get_recall_steps` | Progress on a fraud report |
| `review_supplier_list` | Findings over the whole supplier list |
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
- `POST /api/v1/risk-signals`: a bank or data partner sends an account or phone warning
- `POST /api/v1/fraud-reports` and `GET /api/v1/fraud-reports/{id}`

For a payment started by an AI agent, add `agent_id` and `payment_reference` to `check-payee`.

**Webhooks:**
- `bank_change.held`, `bank_change.approved`, `bank_change.blocked`, `bank_change.rejected`
- each signed `x-payeelock-signature: sha256=HMAC(secret, body)`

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
| `src/safeguards.js` | Passcodes, contact-change rules, risk signals, blocklist rules, fraud reports, supplier review, agent approvals, results |
| `src/mcp.js` | The 17 Claude tools and their instructions |
| `src/api.js` | REST API for platforms |
| `src/web.js`, `src/web2.js`, `src/web3.js`, `src/views.js` | Screens, Hindi labels, styling |
| `src/jobs.js` | Weekly digest email, weekly supplier review, follow-ups to banks abroad, retention purge |
| `src/seed.js` | Demo data: Shakti Auto Components (Pune), its CA firm and a second client |
| `src/db.js` | SQLite schema and migrations |
| `test/e2e.js` | End-to-end test acting as Claude (MCP) and as users (web) |
| `test/followups.js` | Tests the automatic follow-ups to a bank abroad |
| `test/safeguards.js` | Tests every safeguard, including attempts to get round it |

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
- **Not connected yet, because each needs a contract or membership:** Swift Payment Pre-validation, iPiD, India's Suspect Registry and phone-risk rating, Australia's fraud exchange (AFCX) and bank risk scores. Access to the fraud registries is generally limited to banks and members. Until then a person records the answer, or a partner sends it through the API.
- Automatic follow-ups are sent only when email (`SMTP_URL`) is set up; otherwise they wait in Outbox to be copied. They also need the app to be awake, and free hosting sleeps when idle.
- The AI-agent rule works only if the payment platform sends the agent's name with each payment.
- A passcode helps only if it was agreed safely, in person or by phone, before any request.
- PayeeLock's own log-in does not have two-step verification yet. Add it before real use.
- Compliance pages are records of what was done, not legal advice or proof of compliance.
- PayeeLock records the checks that were done. It does not guarantee who owns an account, and it does not decide tax rates.

## What we chose not to build

- **Our own deepfake detector.** Passcodes, callbacks and a second channel are cheaper and do not depend on spotting ever-better fakes.
- **Tracking how users type or move the mouse.** That data sits in the payer's bank or payment app, not here.
- **Our own model for finding accounts that pass on stolen money.** It needs bank-wide payment data. PayeeLock uses such warnings instead.
- **Joining Singapore's COSMIC.** It is a bank-only platform for money-laundering risks.
- **Letting AI decide approvals.** Fixed rules can be explained to an auditor.
- **Cheque controls.** Cheques are a small part of the payments PayeeLock is for.
- **Selling "refund readiness".** Most refund schemes leave out business payments, so that would mislead customers.

## Design rules that must not change

1. No AI keys or models inside the app.
2. Claude and platforms can log, read and ask, but never approve, release or override.
3. Callbacks and confirmations go only to contacts already on file.
