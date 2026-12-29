// Additional screens: invoices, tax papers, vendor import, auditor reports, outbox, metrics, public pages.
const express = require('express');
const { all, get, run, now, audit } = require('./db');
const S = require('./service');
const R = require('./rules');
const C = require('./compliance');
const I = require('./integrations');
const J = require('./jobs');
const V = require('./views');
const { esc, inr, when } = V;

const pub = express.Router();   // no login
const app = express.Router();   // logged-in (mounted after requireUser)

function page(req, res, opts) {
  const flash = req.query.ok ? { type: 'ok', text: req.query.ok } : req.query.err ? { type: 'err', text: req.query.err } : null;
  res.send(V.layout({ user: req.user, workspaces: req.workspaces, ws: req.ws, flash, lang: req.lang, ...opts }));
}
const back = (res, url, ok, err) => res.redirect(`${url.replace(/[?&](ok|err)=[^&]*/g, '')}${url.includes('?') ? '&' : '?'}${ok ? 'ok=' + encodeURIComponent(ok) : 'err=' + encodeURIComponent(err)}`);
function act(fn, okMsg, urlFn) {
  return async (req, res) => {
    const url = urlFn ? urlFn(req) : req.get('referer') || '/';
    try { const r = await fn(req, res); if (res.headersSent) return; if (typeof r === 'string' && /[?&]ok=/.test(r)) return res.redirect(r); back(res, typeof r === 'string' ? r : url, typeof okMsg === 'function' ? okMsg(r) : okMsg); }
    catch (e) { if (e instanceof S.RuleError || e.message) { if (!(e instanceof S.RuleError)) console.error(e); return back(res, url, null, e.message); } back(res, url, null, 'Something went wrong.'); }
  };
}
const isApprover = (req) => S.APPROVER_ROLES.has(req.user.role);

// ---------- CSV helpers ----------
function parseCsv(text) {
  const rows = []; let row = []; let cell = ''; let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; }
    else if (c === '"') q = true; else if (c === ',') { row.push(cell); cell = ''; } else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(r => r.some(x => x.trim()));
}
const csvCell = (x) => `"${String(x ?? '').replace(/"/g, '""')}"`;
const toCsv = (header, rows) => [header.join(','), ...rows.map(r => r.map(csvCell).join(','))].join('\n');

// ---------- Invoices ----------
app.get('/invoices', (req, res) => {
  const w = req.ws;
  const rows = all('SELECT i.*, v.legal_name FROM invoices i JOIN vendors v ON v.id = i.vendor_id WHERE i.workspace_id = ? ORDER BY i.status, i.due_date', w.id);
  const vendors = S.listVendors(w.id);
  page(req, res, { title: 'Invoices', active: 'invoices', body: `<h1>Supplier invoices</h1><p class="sub">Fixed deadline rules: India MSME 45-day payment limit (MSMED Act s.15, Income-tax s.43B(h)), GST 180-day input-credit rule, Australia no-ABN withholding. Each open invoice also shows the payment gate's answer.</p>
    <div class="card"><table><tr><th>Invoice</th><th>Supplier</th><th>Amount</th><th>Invoice date</th><th>Due</th><th>Deadline rules</th><th>Gate</th><th>Status</th></tr>
    ${rows.map(i => {
      const v = S.vendorById(w.id, i.vendor_id);
      const fl = C.invoiceFlags(i, v, w.country || 'IN');
      const g = i.status === 'OPEN' ? S.gateCheck(w.id, { vendor: v.id, amount: i.amount }, 'system:invoice-list', 'system', true).decision : '';
      return `<tr><td>${esc(i.number)} ${i.source === 'claude' ? V.badge('via Claude', 'claude') : ''}</td><td><a href="/vendors/${v.id}">${esc(i.legal_name)}</a></td><td>${i.currency === 'INR' ? inr(i.amount) : `${esc(i.currency)} ${esc(i.amount)}`}</td><td>${esc(i.invoice_date)}</td><td>${esc(i.due_date)}</td>
      <td class="small">${fl.map(f => `<div class="flag ${esc(f.severity)}" style="margin:2px 0;padding:4px 8px"><code>${esc(f.code)}</code> ${esc(f.message)}</div>`).join('')}</td><td>${g ? V.decisionBadge(g) : ''}</td>
      <td>${i.status === 'OPEN' ? `<form method="post" action="/invoices/${i.id}/paid" class="inline"><button class="secondary" style="padding:3px 8px">Mark paid</button></form>` : `${V.badge('PAID', 'allow')} <span class="small muted">${esc(when(i.paid_at))}</span>`}</td></tr>`;
    }).join('') || '<tr><td colspan="8" class="muted">No invoices.</td></tr>'}</table></div>
    <div class="card"><h2>Add invoice</h2><form method="post" action="/invoices"><div class="row3"><div><label>Supplier</label><select name="vendor">${vendors.map(v => `<option value="${v.id}">${esc(v.legal_name)}</option>`).join('')}</select></div>
      <div><label>Invoice number</label><input name="number" required></div><div><label>Amount (₹)</label><input name="amount" type="number" required></div></div>
      <div class="row3"><div><label>Invoice date</label><input name="invoice_date" type="date" required></div><div><label>Due date</label><input name="due_date" type="date"></div><div><label>Agreed payment terms (days)</label><input name="payment_terms_days" type="number"></div></div>
      <p><button>Add invoice</button> <span class="small muted">Or ask Claude: "Log this invoice in PayeeLock" with the PDF.</span></p></form></div>` });
});
app.post('/invoices', act((req) => { const v = S.vendorById(req.ws.id, req.body.vendor); if (!v) throw new S.RuleError('Supplier not found'); C.logInvoice(req.ws.id, v, req.body, req.user.email, 'user'); }, 'Invoice added.'));
app.post('/invoices/:id/paid', act((req) => {
  const i = get('SELECT * FROM invoices WHERE id = ? AND workspace_id = ?', Number(req.params.id), req.ws.id);
  if (!i) throw new S.RuleError('Invoice not found');
  const g = S.gateCheck(req.ws.id, { vendor: i.vendor_id, amount: i.amount }, req.user.email, 'user');
  if (g.decision !== 'ALLOW') throw new S.RuleError(`Payment gate says ${g.decision}: ${g.reasons.filter(r => !r.code.startsWith('INFO')).map(r => r.message).join(' ')}`);
  run("UPDATE invoices SET status = 'PAID', paid_at = ? WHERE id = ?", now(), i.id);
  audit(req.ws.id, req.user.email, 'user', 'invoice.paid', 'vendor', i.vendor_id, { invoice: i.number, amount: i.amount });
}, 'Marked paid.'));

// ---------- Tax-residency papers ----------
app.get('/tax', (req, res) => {
  const w = req.ws;
  const payer = (w.country || 'IN').toUpperCase();
  const foreign = S.listVendors(w.id).filter(v => (v.country || payer) !== payer);
  const today = new Date().toISOString().slice(0, 10);
  const soon = new Date(Date.now() + 60 * 86400000).toISOString().slice(0, 10);
  page(req, res, { title: 'Tax papers', active: 'tax', body: `<h1>Foreign suppliers: tax-residency papers</h1>
    <p class="sub">Payer country: <b>${esc(payer)}</b>. Required before applying a treaty rate: ${esc((C.PAYER_RULES[payer]?.required || []).map(t => C.DOC_TYPES[t]).join(' + ') || 'not configured')}. PayeeLock checks validity on each payment date and shows filing deadlines; it does not decide tax rates. A person confirms any treaty rate.</p>
    ${foreign.map(v => {
      const st = C.treatyStatus(w.id, v);
      const docs = all('SELECT * FROM tax_documents WHERE vendor_id = ? ORDER BY valid_to DESC', v.id);
      return `<div class="card"><div class="sp"><h2><a href="/vendors/${v.id}">${esc(v.legal_name)}</a> <span class="small muted">${esc(v.country)}</span></h2>${st.applies ? (st.ok ? V.badge('papers valid today', 'allow') : V.badge('papers missing / expired', 'block')) : ''}</div>
      <table><tr><th>Paper</th><th>Valid from</th><th>Valid to</th><th>Issuer</th><th>Treaty rate (confirmed by a person)</th><th>Added by</th></tr>
      ${docs.map(d => `<tr><td>${esc(C.DOC_TYPES[d.doc_type] || d.doc_type)}</td><td>${esc(d.valid_from)}</td><td>${esc(d.valid_to)} ${d.valid_to && d.valid_to < today ? V.badge('expired', 'block') : d.valid_to && d.valid_to <= soon ? V.badge('expires soon', 'hold') : V.badge('ok', 'allow')}</td><td>${esc(d.issuer)}</td><td>${esc(d.treaty_rate_confirmed) || '<span class="muted">not confirmed</span>'}</td><td class="small">${esc(d.added_by)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No papers on file.</td></tr>'}</table>
      ${st.applies && !st.ok ? `<div class="flag high">${esc([...st.missing.map(m => `${m.type} missing`), ...st.expired.map(e => `${e.type} expired ${e.valid_to}`)].join(', '))}. ${esc(st.default_note)}</div>` : ''}
      ${st.applies ? `<p class="small">If paid today: ${st.deadlines.map(d => `${esc(d.what)} by <b>${esc(d.due)}</b> <span class="muted">(${esc(d.source)})</span>`).join('; ')}</p>` : ''}
      <details><summary>Add paper</summary><form method="post" action="/tax"><input type="hidden" name="vendor_id" value="${v.id}">
        <div class="row3"><div><label>Type</label><select name="doc_type">${Object.entries(C.DOC_TYPES).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></div><div><label>Valid from</label><input type="date" name="valid_from"></div><div><label>Valid to</label><input type="date" name="valid_to"></div></div>
        <div class="row3"><div><label>Issuer</label><input name="issuer"></div><div><label>Reference</label><input name="reference"></div><div><label>Treaty rate confirmed (e.g. "10% royalties, confirmed by CA")</label><input name="treaty_rate_confirmed"></div></div>
        <p><button>Add paper</button></p></form></details></div>`;
    }).join('') || '<div class="card muted">No foreign suppliers.</div>'}` });
});
app.post('/tax', act((req) => { const v = S.vendorById(req.ws.id, req.body.vendor_id); if (!v) throw new S.RuleError('Supplier not found'); C.addTaxDocument(req.ws.id, v.id, req.body, req.user.email, 'user'); }, 'Paper added.'));

// ---------- Vendor master import (Tally / Zoho / any CSV) ----------
const IMPORT_SAMPLE = `Name,GSTIN/UIN,PAN/IT No,Email,Phone,Email domain,Country,Udyam,MSME category,Account,IFSC,Account name
Sai Castings Pvt Ltd,27AABCS1111A1Z${R.gstinCheckChar('27AABCS1111A1Z')},AABCS1111A,accounts@saicastings.in,+91 98230 11122,saicastings.in,IN,UDYAM-MH-26-0012345,SMALL,60012345678901,MAHB0000123,Sai Castings Pvt Ltd`;
app.get('/vendors/import', (req, res) => page(req, res, { title: 'Import suppliers', active: 'vendors', body: `<h1>Import suppliers</h1><p class="sub">Paste or load a CSV exported from Tally (ledger list), Zoho Books (contacts) or any spreadsheet. Column names are matched loosely.</p>
  <div class="card"><form method="post" action="/vendors/import"><label>CSV file</label><input type="file" accept=".csv,text/csv" onchange="const f=this.files[0];if(f){f.text().then(t=>document.getElementById('csv').value=t)}">
  <label>CSV text</label><textarea id="csv" name="csv" class="mono" style="min-height:140px">${esc(IMPORT_SAMPLE)}</textarea>
  ${isApprover(req) ? `<label><input type="checkbox" name="trust_bank" value="1" style="width:auto"> Treat imported bank details as your existing verified vendor master (approvers only; logged). Otherwise every imported account starts on HOLD.</label>` : '<p class="small muted">Imported bank details start on HOLD.</p>'}
  <p><button>Import</button></p></form></div>` }));

function pick(header, row, names) { const i = header.findIndex(h => names.includes(h)); return i >= 0 ? (row[i] || '').trim() : ''; }
app.post('/vendors/import', act((req) => {
  const rows = parseCsv(String(req.body.csv || ''));
  if (rows.length < 2) throw new S.RuleError('Need a header row and at least one supplier.');
  const h = rows[0].map(x => x.trim().toLowerCase());
  const trust = req.body.trust_bank === '1' && isApprover(req);
  let added = 0, skipped = 0, held = 0;
  for (const r of rows.slice(1, 2001)) {
    const d = {
      legal_name: pick(h, r, ['name', 'legal name', 'company name', 'contact name', 'party name', 'vendor', 'supplier']),
      gstin: pick(h, r, ['gstin', 'gstin/uin', 'gst identification number (gstin)', 'gst number']), pan: pick(h, r, ['pan', 'pan/it no', 'pan number']),
      contact_email: pick(h, r, ['email', 'emailid', 'email id', 'contact email']), contact_phone: pick(h, r, ['phone', 'mobile', 'mobile phone', 'contact phone']),
      email_domains: pick(h, r, ['email domain', 'domain', 'domains']), country: pick(h, r, ['country', 'country code']) || 'IN',
      udyam: pick(h, r, ['udyam', 'udyam number', 'msme registration']), msme_category: pick(h, r, ['msme category', 'msme type', 'enterprise type']),
      abn: pick(h, r, ['abn']), contact_name: pick(h, r, ['contact person', 'contact']),
    };
    const bank = { bank_account: pick(h, r, ['account', 'account number', 'bank account', 'a/c no']), bank_routing: pick(h, r, ['ifsc', 'ifsc code', 'swift', 'bic']), bank_account_name: pick(h, r, ['account name', 'beneficiary name']) };
    if (!d.legal_name) { skipped++; continue; }
    if (!d.email_domains && d.contact_email.includes('@')) d.email_domains = d.contact_email.split('@')[1];
    try {
      const res = S.registerVendor(req.ws.id, trust ? d : { ...d, ...bank, bank_country: d.country }, req.user.email, 'user');
      if (trust && bank.bank_account) {
        run(`UPDATE vendors SET bank_account = ?, bank_routing = ?, bank_country = ?, bank_account_name = ?, bank_status = 'VERIFIED', bank_verified_at = ?, first_payment_done = 1 WHERE id = ?`,
          R.normAccount(bank.bank_account), bank.bank_routing.toUpperCase(), d.country.toUpperCase(), bank.bank_account_name || d.legal_name, now(), res.vendor.id);
      }
      if (res.request) held++;
      added++;
    } catch (e) { skipped++; }
  }
  audit(req.ws.id, req.user.email, 'user', 'vendor.imported', null, null, { added, skipped, held, trusted_bank_details: trust });
  return `/vendors?ok=${encodeURIComponent(`Imported ${added} suppliers (${held} bank accounts on HOLD${trust ? ', existing accounts trusted by approver' : ''}); skipped ${skipped}.`)}`;
}, null));

// ---------- Auditor reports: segregation of duties, internal financial controls ----------
function controlRows(ws) {
  return all('SELECT cr.*, v.legal_name FROM change_requests cr JOIN vendors v ON v.id = cr.vendor_id WHERE cr.workspace_id = ? ORDER BY cr.id', ws).map(r => {
    const cbs = all('SELECT * FROM callbacks WHERE request_id = ?', r.id);
    const links = all('SELECT * FROM confirm_links WHERE request_id = ?', r.id);
    const confirmers = [...new Set([...cbs.map(c => c.logged_by), ...links.map(l => l.created_by)])];
    const oob = cbs.some(c => ['CONFIRMED', 'DENIED'].includes(c.outcome)) || links.some(l => ['CONFIRMED', 'DENIED'].includes(l.response));
    const sodOk = r.status !== 'APPROVED' || (r.decided_by !== r.requested_by && !confirmers.includes(r.decided_by));
    const exceptions = [];
    if (r.status === 'APPROVED' && !oob) exceptions.push('approved without out-of-band confirmation');
    if (!sodOk) exceptions.push('segregation of duties breached');
    if (r.status === 'APPROVED' && !['MATCH', 'CLOSE_MATCH'].includes(r.name_lookup) && (r.new_bank_country || 'IN') === 'IN') exceptions.push('no bank name look-up');
    const hours = r.decided_at ? Math.round((new Date(r.decided_at) - new Date(r.created_at)) / 3600000) : null;
    return { r, confirmers, oob, sodOk, exceptions, hours };
  });
}
app.get('/reports', (req, res) => {
  const rows = controlRows(req.ws.id);
  const cc = all("SELECT c.*, v.legal_name FROM contact_changes c JOIN vendors v ON v.id = c.vendor_id WHERE c.workspace_id = ? ORDER BY c.id DESC", req.ws.id);
  const early = all("SELECT * FROM audit WHERE workspace_id = ? AND action = 'vendor.cooling_off_released_early' ORDER BY id DESC", req.ws.id);
  const exc = rows.filter(x => x.exceptions.length);
  page(req, res, { title: 'Auditor reports', active: 'reports', body: `<h1>Controls report for auditors</h1><p class="sub">Evidence for internal financial controls (Companies Act s.134(5)(e)), CARO 2020 clause 3(xi) and insurer verification conditions. <a href="/reports.csv">Download CSV</a></p>
    <div class="grid g4"><div class="card"><div class="kpi">${rows.length}<small>bank-change requests</small></div></div><div class="card"><div class="kpi">${rows.filter(x => x.oob).length}<small>with logged supplier confirmation</small></div></div>
    <div class="card"><div class="kpi">${rows.filter(x => x.r.status === 'BLOCKED').length}<small>blocked as fraud</small></div></div><div class="card"><div class="kpi">${exc.length}<small>control exceptions</small></div></div></div>
    <div class="card"><h2>Control exceptions</h2>${exc.length ? `<table>${exc.map(x => `<tr><td><a href="/requests/${x.r.id}">#${x.r.id}</a></td><td>${esc(x.r.legal_name)}</td><td>${esc(x.exceptions.join('; '))}</td></tr>`).join('')}</table>` : '<p class="muted">None.</p>'}</div>
    <div class="card"><h2>Segregation of duties, every request</h2><table><tr><th>#</th><th>Supplier</th><th>Status</th><th>Logged by</th><th>Confirmed by</th><th>Decided by</th><th>Supplier confirmation</th><th>Name look-up</th><th>Hours to decide</th><th>SoD</th></tr>
    ${rows.map(x => `<tr><td><a href="/requests/${x.r.id}">#${x.r.id}</a></td><td>${esc(x.r.legal_name)}</td><td>${V.statusBadge(x.r.status)}</td><td class="small">${esc(x.r.requested_by)}</td><td class="small">${esc(x.confirmers.join(', '))}</td><td class="small">${esc(x.r.decided_by)}</td><td>${x.oob ? 'Yes' : 'No'}</td><td class="small">${esc(x.r.name_lookup)}</td><td>${x.hours ?? ''}</td><td>${x.sodOk ? V.badge('ok', 'allow') : V.badge('breach', 'block')}</td></tr>`).join('')}</table></div>
    <div class="card"><h2>Contact-on-file changes (two-person)</h2><table>${cc.map(c => `<tr><td>${esc(c.legal_name)}</td><td class="small mono">${esc(c.changes)}</td><td class="small">proposed by ${esc(c.proposed_by)}</td><td>${esc(c.status)}</td><td class="small">${esc(c.decided_by)}</td></tr>`).join('') || '<tr><td class="muted">None.</td></tr>'}</table></div>
    <div class="card"><h2>Cooling-off ended early</h2><table>${early.map(a => `<tr><td class="small">${esc(when(a.at))}</td><td>${esc(a.actor)}</td><td class="small mono">${esc(a.detail)}</td></tr>`).join('') || '<tr><td class="muted">None.</td></tr>'}</table></div>` });
});
app.get('/reports.csv', (req, res) => {
  const rows = controlRows(req.ws.id);
  res.setHeader('content-type', 'text/csv'); res.setHeader('content-disposition', 'attachment; filename="payeelock-controls.csv"');
  res.send(toCsv(['request_id', 'supplier', 'status', 'risk', 'logged_by', 'source', 'confirmed_by', 'decided_by', 'supplier_confirmation', 'name_lookup', 'hours_to_decide', 'sod_ok', 'exceptions', 'created_at', 'decided_at'],
    rows.map(x => [x.r.id, x.r.legal_name, x.r.status, x.r.risk, x.r.requested_by, x.r.source, x.confirmers.join(' / '), x.r.decided_by, x.oob ? 'yes' : 'no', x.r.name_lookup, x.hours, x.sodOk ? 'yes' : 'no', x.exceptions.join('; '), x.r.created_at, x.r.decided_at])));
});

// ---------- Outbox, webhooks, digest ----------
app.get('/outbox', (req, res) => {
  const mails = all('SELECT * FROM outbox WHERE workspace_id = ? ORDER BY id DESC LIMIT 100', req.ws.id);
  const hooks = all('SELECT * FROM webhook_deliveries WHERE workspace_id = ? ORDER BY id DESC LIMIT 50', req.ws.id);
  page(req, res, { title: 'Outbox', active: 'outbox', body: `<h1>Outbox</h1><p class="sub">Emails PayeeLock sent or prepared, and webhook deliveries to your platform. ${process.env.SMTP_URL ? 'Email sending is on.' : 'Email sending is off (no SMTP configured): copy each message and send it from your own mailbox to the address shown.'}</p>
    <div class="card"><h2>Emails</h2><table><tr><th>When</th><th>Kind</th><th>To</th><th>Subject</th><th>Status</th></tr>${mails.map(m => `<tr><td class="small">${esc(when(m.created_at))}</td><td>${esc(m.kind)}</td><td class="mono small">${esc(m.to_addr)}</td><td><details><summary>${esc(m.subject)}</summary><pre class="email">${esc(m.body)}</pre></details></td><td>${esc(m.status)}${m.error ? `<br><span class="small muted">${esc(m.error)}</span>` : ''}</td></tr>`).join('') || '<tr><td class="muted">Nothing yet.</td></tr>'}</table></div>
    <div class="card"><h2>Webhook deliveries</h2><table><tr><th>When</th><th>Event</th><th>URL</th><th>Result</th></tr>${hooks.map(h => `<tr><td class="small">${esc(when(h.at))}</td><td>${esc(h.event)}</td><td class="small mono">${esc(h.url)}</td><td>${esc(h.status || h.error)}</td></tr>`).join('') || '<tr><td class="muted">None. Set a webhook URL in Policy.</td></tr>'}</table></div>` });
});
app.post('/digest/send', act(async (req) => { await J.sendDigest(req.ws.id, req.user.email); }, 'Digest sent (see Outbox).'));

// ---------- Founder metrics (validation plan) ----------
app.get('/metrics', (req, res) => {
  const c = (sql, ...p) => get(sql, ...p).c;
  const byCaller = all("SELECT actor_type, count(*) AS c FROM audit WHERE action = 'gate.checked' GROUP BY actor_type");
  const approved = c("SELECT count(*) AS c FROM change_requests WHERE status = 'APPROVED'");
  const approvedOob = all("SELECT id FROM change_requests WHERE status = 'APPROVED'").filter(r => get("SELECT 1 AS x FROM callbacks WHERE request_id = ? AND outcome = 'CONFIRMED' UNION SELECT 1 FROM confirm_links WHERE request_id = ? AND response = 'CONFIRMED'", r.id, r.id)).length;
  const fast = all("SELECT created_at, decided_at FROM change_requests WHERE status = 'APPROVED'").filter(r => new Date(r.decided_at) - new Date(r.created_at) <= 48 * 3600000).length;
  const proClicks = c("SELECT count(*) AS c FROM audit WHERE action = 'pricing.pro_interest'");
  const activeCompanies = c("SELECT count(DISTINCT workspace_id) AS c FROM audit WHERE at >= ?", new Date(Date.now() - 30 * 86400000).toISOString());
  page(req, res, { title: 'Metrics', active: 'metrics', body: `<h1>Validation metrics</h1><p class="sub">What the pilot measures. Kill criterion from the plan: if fewer than 2 of 5 pilot CA firms would pay ₹9,999 after 4 weeks, go platform-only.</p>
    <div class="grid g4">
      <div class="card"><div class="kpi">${approved ? Math.round(100 * fast / approved) : 0}%<small>north star: bank changes resolved with logged confirmation within 48h (${fast}/${approved})</small></div></div>
      <div class="card"><div class="kpi">${approvedOob}/${approved}<small>approved with out-of-band confirmation</small></div></div>
      <div class="card"><div class="kpi">${activeCompanies ? Math.round(100 * proClicks / activeCompanies) : 0}%<small>fake-door Pro click-through (${proClicks} clicks / ${activeCompanies} active companies; target ≥5%)</small></div></div>
      <div class="card"><div class="kpi">${c('SELECT count(*) AS c FROM workspaces')}<small>companies · ${c('SELECT count(*) AS c FROM users')} users</small></div></div></div>
    <div class="grid g3"><div class="card"><h2>Gate checks by caller</h2><table>${byCaller.map(b => `<tr><td>${esc(b.actor_type)}</td><td>${b.c}</td></tr>`).join('')}</table><p class="small muted">"claude" and "platform" calls show the agent-gate use case.</p></div>
    <div class="card"><h2>Fraud stopped</h2><p class="kpi">${c("SELECT count(*) AS c FROM change_requests WHERE status = 'BLOCKED'")}<small>accounts blocked · ${c('SELECT count(DISTINCT hash) AS c FROM network_bad_accounts')} in the shared signal</small></p></div>
    <div class="card"><h2>Name checks</h2><p class="kpi">${c('SELECT count(*) AS c FROM name_checks')}<small>run · ${c('SELECT count(*) AS c FROM name_checks WHERE billable = 1')} billable at ₹${I.PRICE_PER_CHECK_INR}</small></p></div></div>` });
});

// ---------- Public pages ----------
const hits = new Map();
pub.get('/verify', (req, res) => {
  let result = '';
  const acct = R.normAccount(req.query.account || '');
  if (acct) {
    const k = req.ip; const n = (hits.get(k) || 0) + 1; hits.set(k, n); setTimeout(() => hits.set(k, (hits.get(k) || 1) - 1), 3600000);
    if (n > 30) result = '<div class="msg err">Too many checks from your network. Try again in an hour.</div>';
    else if (acct.length < 6) result = '<div class="msg err">Enter the full account number.</div>';
    else {
      const h = R.accountHash(acct);
      const bad = require('./safeguards').networkReports(h);
      const good = get('SELECT count(*) AS c FROM network_confirmed WHERE hash = ?', h).c;
      result = bad ? `<div class="card" style="border-color:var(--block)"><div class="gate">${V.badge('REPORTED', 'block')}</div><p>Businesses using PayeeLock have blocked this account as fraudulent <b>${bad}</b> time(s). Do not pay it. Call the person you think you are paying on a number you already had, and report to <b>cybercrime.gov.in</b> or call <b>1930</b> if you have already paid.</p><p class="small">Is this your account, reported by mistake? <a href="/dispute">Ask for a correction</a>.</p></div>`
        : `<div class="card"><div class="gate">${V.badge('NO REPORTS', 'muted')}</div><p>No PayeeLock customer has reported this account.${good ? ` It has been confirmed by a supplier to ${good} business(es).` : ''} That is <b>not</b> proof it is safe: also use your bank's free name look-up before paying, and confirm any change of bank details by calling a number you already had.</p></div>`;
    }
  }
  res.send(V.layout({ title: 'Check a payee', body: `<div class="login" style="max-width:640px"><div class="card"><h1>Check an account before you pay</h1><p class="sub">Free for anyone paying a builder, contractor, college or supplier. We only compare a one-way fingerprint of the number; we never store what you type.</p>
    <form><label>Account number</label><input name="account" value="${esc(req.query.account || '')}" autocomplete="off"><p><button>Check</button></p></form></div>${result}
    <p class="small muted"><a href="/sop">Free bank-change policy template</a> · <a href="/dispute">Ask for a correction</a> · <a href="/benchmark">Benchmark</a> · <a href="/login">PayeeLock for businesses</a></p></div>` }));
});

pub.get('/sop', (req, res) => res.send(V.layout({ title: 'Vendor bank change SOP', body: `<div class="card" style="max-width:860px;margin:0 auto">
  <div class="sp"><h1>Supplier bank-detail change policy (template)</h1><button class="noprint" onclick="window.print()">Print</button></div>
  <p class="sub">Free template for Indian SMEs and their CA firms. Adapt the numbers in brackets to your own policy. PayeeLock enforces each step.</p>
  <ol>
    <li><b>Treat every bank-detail change as a red flag.</b> Changes are uncommon. Never act on a single email, letter or WhatsApp message.</li>
    <li><b>Hold.</b> The new account is not payable until steps 3 to 6 are complete. Keep paying the old verified account if it is still valid, or wait.</li>
    <li><b>Confirm out of band.</b> Call the supplier on the phone number already in your records, never one in the request. For high-risk changes (foreign account, name mismatch, lookalike email domain) also confirm by a second channel, e.g. a confirmation email to the address on file. Voice and video can be faked, so ask for a passcode agreed in advance and put unscripted questions about past dealings. Never confirm or approve during a call or meeting the requester started: hang up and call back.</li>
    <li><b>Check the name.</b> Use your bank's free beneficiary name look-up (RBI requirement for NEFT/RTGS since 1 April 2025) and record what it showed.</li>
    <li><b>Two people.</b> The person who received the request, the person who called back and the approver must not all be the same person. Changes to a supplier's phone or email on file also need a second person, a confirmation through the old contact and a second channel, and a wait of [24] hours before the new contact is used.</li>
    <li><b>Re-check old records.</b> Repeat the name look-up for every active supplier at least every [12] months, and remove suppliers you no longer use.</li>
    <li><b>Two approvers for large amounts.</b> Above [₹10,00,000] at stake, a second, senior approver must also approve.</li>
    <li><b>Never start a payment from an email.</b> Start it from an approved invoice in your own system, and turn on two-step login for banking.</li>
    <li><b>Ask your bank to call you back.</b> Some fraudsters send false instructions straight to the bank. Agree that it calls a known number before acting on any emailed instruction.</li>
    <li><b>Train everyone who pays or changes supplier records,</b> at least once a year, and tell them how to report a suspicion without giving a name.</li>
    <li><b>Cooling-off and first-payment cap.</b> Wait [24] hours after approval and cap the first payment at [₹1,00,000] until the supplier confirms receipt.</li>
    <li><b>Keep evidence.</b> Keep the original message, the callback (number, person, time, outcome), the name look-up result and the approver for [8] years. Auditors ask under CARO 2020 clause 3(xi); many insurers require proof of callback to a number on file before paying a social-engineering claim.</li>
    <li><b>If fraud is suspected:</b> block the account, tell the real supplier, report on cybercrime.gov.in or call 1930 within hours, and inform your bank to attempt a recall.</li>
  </ol></div>` })));

const SPEC = {
  name: 'PayeeLock payee-safety gate', version: '1.0',
  principle: 'Agents and platforms may log, read and ask; only people may approve. There is no approve, release or override operation.',
  mcp: { endpoint: '/mcp/{workspace_token}', transport: 'Streamable HTTP (stateless)',
    tools: ['list_vendors', 'register_vendor', 'log_bank_change_request', 'get_change_status', 'check_payee_before_payment', 'screen_payment_rows', 'list_pending_risks', 'save_note', 'get_evidence_pack_link', 'log_invoice', 'add_tax_document', 'get_tax_status', 'run_bank_name_check', 'lookup_gstin', 'report_suspected_fraud', 'get_recall_steps', 'review_supplier_list'] },
  rest: { auth: 'Authorization: Bearer {workspace_token}', endpoints: [
    'POST /api/v1/check-payee {vendor, account?, amount?, payment_date?, agent_id?, payment_reference?} -> {decision: ALLOW|HOLD|BLOCK, reasons:[{code,message}]}',
    'POST /api/v1/bank-changes {vendor, new_account, new_routing, new_bank_country, new_account_name, sender_email} -> HOLD',
    'GET /api/v1/bank-changes/{id}', 'POST /api/v1/vendors {legal_name, gstin, ...} (create; contacts on file set only on create)', 'POST /api/v1/invoices {vendor, number, amount, invoice_date}',
    'POST /api/v1/risk-signals {kind: ACCOUNT|PHONE, value, level: MEDIUM|HIGH|VERY_HIGH, source, reference?, valid_days?}', 'POST /api/v1/fraud-reports {description, vendor?, money_sent, amount?, paid_at?, account?, country?} -> recall steps and letter', 'GET /api/v1/fraud-reports/{id}'] },
  webhooks: { events: ['bank_change.held', 'bank_change.approved', 'bank_change.blocked', 'bank_change.rejected'], signature: 'x-payeelock-signature: sha256=HMAC(secret, body)' },
  reason_codes: ['ALLOW_VERIFIED', 'HOLD_NO_VERIFIED_ACCOUNT', 'HOLD_CHANGE_PENDING_VERIFICATION', 'HOLD_COOLING_OFF', 'HOLD_FIRST_PAYMENT_CAP', 'HOLD_GSTIN_INACTIVE', 'HOLD_TAX_RESIDENCY_DOCS', 'HOLD_NO_ABN_WITHHOLD_47', 'HOLD_ACCOUNT_RISK_SIGNAL', 'HOLD_ACCOUNT_IN_FRAUD_REPORT', 'HOLD_RECHECK_FAILED', 'HOLD_RECHECK_DUE', 'HOLD_AGENT_NEEDS_HUMAN_APPROVAL', 'BLOCK_ACCOUNT_RISK_SIGNAL', 'BLOCK_ACCOUNT_IN_FRAUD_REPORT', 'INFO_ACCOUNT_RISK_SIGNAL', 'INFO_AGENT_APPROVED_BY_PERSON', 'BLOCK_UNKNOWN_VENDOR', 'BLOCK_ACCOUNT_NOT_ON_FILE', 'BLOCK_REJECTED_ACCOUNT', 'BLOCK_KNOWN_BAD_ACCOUNT', 'BLOCK_NETWORK_BAD_ACCOUNT', 'BLOCK_EMPLOYEE_ACCOUNT_MATCH', 'BLOCK_DUPLICATE_ACCOUNT', 'INFO_CHANGE_PENDING', 'INFO_WHT_DEADLINE'],
};
pub.get('/api/v1/spec', (req, res) => res.json(SPEC));
pub.get('/docs', (req, res) => res.send(V.layout({ title: 'Developer docs', body: `<div class="card" style="max-width:960px;margin:0 auto"><h1>PayeeLock gate: tool and API contract</h1><p class="sub">${esc(SPEC.principle)} Machine-readable: <a href="/api/v1/spec">/api/v1/spec</a></p>
  <h2>MCP (for Claude and other agents)</h2><p class="mono">${esc(SPEC.mcp.endpoint)}</p><p>${SPEC.mcp.tools.map(t => `<span class="pill mono">${t}</span>`).join(' ')}</p>
  <h2>REST (for platforms such as Volopay)</h2><p class="mono">${esc(SPEC.rest.auth)}</p><ul>${SPEC.rest.endpoints.map(e => `<li class="mono small">${esc(e)}</li>`).join('')}</ul>
  <h2>Webhooks</h2><p>${SPEC.webhooks.events.map(e => `<span class="pill mono">${e}</span>`).join(' ')}</p><p class="mono small">${esc(SPEC.webhooks.signature)}</p>
  <h2>Reason codes</h2><p>${SPEC.reason_codes.map(e => `<span class="pill mono">${e}</span>`).join(' ')}</p></div>` })));

module.exports = { pub, app, parseCsv };
