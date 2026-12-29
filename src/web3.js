// Safeguards screens: fraud reports, supplier review, risk signals, shared blocklist, AI agent payments, results, compliance.
const express = require('express');
const { all, get } = require('./db');
const S = require('./service');
const G = require('./safeguards');
const V = require('./views');
const { esc, inr, when } = V;

const pub = express.Router();
const app = express.Router();
const TABS = [['/safeguards', 'Overview'], ['/fraud-reports', 'Fraud reports'], ['/supplier-review', 'Supplier review'], ['/signals', 'Risk signals'], ['/blocklist', 'Shared blocklist'], ['/agents', 'AI agent payments'], ['/results', 'Results'], ['/compliance', 'Compliance']];

function page(req, res, tab, title, body) {
  const flash = req.query.ok ? { type: 'ok', text: req.query.ok } : req.query.err ? { type: 'err', text: req.query.err } : null;
  const nav = `<p class="noprint">${TABS.map(([h, l]) => `<a class="btn ${h === tab ? '' : 'secondary'}" style="margin:0 6px 6px 0" href="${h}">${l}</a>`).join('')}</p>`;
  res.send(V.layout({ user: req.user, workspaces: req.workspaces, ws: req.ws, flash, lang: req.lang, title, active: 'safeguards', body: nav + body }));
}
const go = (res, url, k, msg) => res.redirect(`${url}?${k}=${encodeURIComponent(msg)}`);
const act = (url, fn, ok) => (req, res) => {
  const u = typeof url === 'function' ? url(req) : url;
  try { const r = fn(req); go(res, typeof r === 'string' ? r : u, 'ok', ok); }
  catch (e) { if (!(e instanceof S.RuleError)) console.error(e); go(res, u, 'err', e instanceof S.RuleError ? e.message : 'Something went wrong.'); }
};
const can = (req) => G.APPROVER_ROLES.has(req.user.role);
const none = (n, t = 'None.') => `<tr><td colspan="${n}" class="muted">${t}</td></tr>`;
const suppliers = (req) => S.listVendors(req.ws.id);
const sev = (s) => V.badge(s, { critical: 'block', high: 'block', medium: 'hold' }[s] || 'muted');

// ---------- overview ----------
app.get('/safeguards', (req, res) => {
  const d = S.pendingRisks(req.ws.id, 7), sig = get('SELECT count(*) AS c FROM risk_signals WHERE workspace_id = ? AND removed_at IS NULL AND expires_at > ?', req.ws.id, new Date().toISOString()).c;
  const card = (href, n, t, text) => `<div class="card"><h2><a href="${href}">${t}</a></h2><div class="kpi">${n}</div><p class="small">${text}</p></div>`;
  page(req, res, '/safeguards', 'Safeguards', `<h1>Safeguards</h1><p class="sub">Extra protection around the hold-and-verify flow.</p><div class="grid g3">
    ${card('/fraud-reports', d.open_fraud_reports, 'Fraud reports', 'Open reports. If money has gone, start the recall here: speed matters most.')}
    ${card('/supplier-review', d.supplier_review_findings, 'Supplier review', 'Findings: old or dormant accounts, shared details, links to employees.')}
    ${card('/signals', sig, 'Risk signals', 'Active warnings from banks and fraud registries about accounts and phone numbers.')}
    ${card('/blocklist', d.open_blocklist_disputes, 'Shared blocklist', 'Open disputes about accounts your company reported.')}
    ${card('/agents', get("SELECT count(*) AS c FROM agent_approvals WHERE workspace_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?", req.ws.id, new Date().toISOString()).c, 'AI agent payments', 'Unused approvals that let an AI agent pay a new or changed payee.')}
    ${card('/compliance', get('SELECT count(*) AS c FROM compliance_reviews WHERE workspace_id = ?', req.ws.id).c, 'Compliance', 'Signed annual reviews, with records for the US, EU and Australia.')}</div>`);
});

// ---------- fraud reports ----------
app.get('/fraud-reports', (req, res) => {
  const rows = all('SELECT i.*, v.legal_name FROM incidents i LEFT JOIN vendors v ON v.id = i.vendor_id WHERE i.workspace_id = ? ORDER BY i.id DESC', req.ws.id);
  page(req, res, '/fraud-reports', 'Fraud reports', `<h1>Report suspected payment fraud</h1><p class="sub">Anyone can report, with or without a name. Report first and check details later: every hour lowers the chance of getting money back.</p>
    <div class="card"><form method="post" action="/fraud-reports">
    <label>What happened?</label><textarea name="description" required></textarea>
    <div class="row3"><div><label>Supplier (if known)</label><select name="vendor"><option value="">Not sure</option>${suppliers(req).map(v => `<option value="${v.id}">${esc(v.legal_name)}</option>`).join('')}</select></div>
    <div><label>Was money sent?</label><select name="money_sent"><option value="0">No, stopped in time</option><option value="1">Yes</option></select></div><div><label>Amount (₹)</label><input name="amount" type="number" min="0"></div></div>
    <div class="row3"><div><label>Paid at (Indian time)</label><input name="paid_at" type="datetime-local"></div><div><label>Discovered at (blank = now)</label><input name="discovered_at" type="datetime-local"></div><div><label>Payment reference</label><input name="payment_reference"></div></div>
    <div class="row3"><div><label>Account the money went to</label><input name="account"></div><div><label>Its bank code</label><input name="bank_code"></div><div><label>Country of your bank</label><select name="country">${Object.entries(G.PLAYBOOKS).map(([k, p]) => `<option value="${k}" ${k === req.ws.country ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select></div></div>
    <label><input type="checkbox" name="anonymous" value="1" style="width:auto"> Do not record my name</label><p><button class="danger">Report</button></p></form></div>
    <div class="card"><table><tr><th>#</th><th>Supplier</th><th>Amount</th><th>Money sent</th><th>Discovered</th><th>Status</th><th>Recovered</th></tr>${rows.map(i => `<tr><td><a href="/fraud-reports/${i.id}">FR-${i.id}</a></td><td>${esc(i.legal_name || 'Unknown')}</td><td>${inr(i.amount)}</td><td>${i.money_sent ? 'Yes' : 'No'}</td><td class="small">${esc(when(i.discovered_at))}</td><td>${V.badge(i.status.replace('_', ' '), { OPEN: 'hold', CONFIRMED: 'block' }[i.status] || 'muted')}</td><td>${i.status === 'CONFIRMED' ? inr(i.amount_recovered) : ''}</td></tr>`).join('') || none(7, 'No reports.')}</table></div>`);
});
app.post('/fraud-reports', act('/fraud-reports', (req) => `/fraud-reports/${G.reportFraud(req.ws.id, req.body, req.user.email, 'user').id}`, 'Report saved. Work through the steps now.'));
app.get('/fraud-reports/:id', (req, res) => {
  let i; try { i = G.incident(req.ws.id, req.params.id); } catch { return res.status(404).send('Not found'); }
  const open = i.status === 'OPEN', gap = (a, b) => `${Math.round((new Date(b) - new Date(a)) / 360000) / 10} hours`;
  page(req, res, '/fraud-reports', `FR-${i.id}`, `<h1>Fraud report FR-${i.id}</h1><p class="sub">${esc(i.legal_name || 'Supplier not known')} · ${inr(i.amount)} · reported by ${esc(i.reported_by)} · ${esc(i.status.replace('_', ' '))}</p>
    <div class="grid g2"><div><div class="card"><h2>What to do now (${esc(i.playbook_country)})</h2>
    ${i.steps.map((s, n) => `<div class="need"><b>${n + 1}. ${esc(s.text)}</b><br>${s.done_at ? `<span class="small">Done ${esc(when(s.done_at))} by ${esc(s.done_by)}${s.note ? `: ${esc(s.note)}` : ''}</span>` : open ? `<form method="post" action="/fraud-reports/${i.id}/step" class="noprint"><input type="hidden" name="code" value="${s.code}"><div class="row"><input name="note" placeholder="Case number or who you spoke to"><button class="secondary">Mark done</button></div></form>` : '<span class="small muted">Not recorded</span>'}</div>`).join('')}</div>
    <div class="card"><h2>Times</h2><table>${i.paid_at ? `<tr><th>Paid</th><td>${esc(when(i.paid_at))}</td></tr>` : ''}<tr><th>Discovered</th><td>${esc(when(i.discovered_at))}${i.paid_at ? ` (${gap(i.paid_at, i.discovered_at)} after payment)` : ''}</td></tr><tr><th>Recall requested</th><td>${i.recall_requested_at ? `${esc(when(i.recall_requested_at))} (${gap(i.discovered_at, i.recall_requested_at)} after discovery)` : 'Not yet'}</td></tr></table></div></div>
    <div><div class="card"><div class="sp"><h2>Recall request to send to your bank</h2><button class="noprint secondary" onclick="window.print()">Print</button></div><pre class="email" style="max-height:none">${esc(i.recall_letter)}</pre></div>
    <div class="card"><h2>Close the report</h2>${open ? (can(req) ? `<form method="post" action="/fraud-reports/${i.id}/close"><div class="row"><div><label>Outcome</label><select name="outcome"><option value="CONFIRMED">Fraud confirmed</option><option value="FALSE_ALARM">False alarm</option></select></div><div><label>Amount recovered (₹)</label><input name="amount_recovered" type="number" min="0" value="0"></div></div><label>What was found</label><input name="reason" required><p><button>Close</button></p></form>` : '<p class="muted">An approver closes the report.</p>') : `<p>${esc(i.status.replace('_', ' '))} by ${esc(i.closed_by)} on ${esc(when(i.closed_at))}. Recovered ${inr(i.amount_recovered)}. ${esc(i.close_reason)}</p>`}</div></div></div>`);
});
app.post('/fraud-reports/:id/step', act((q) => `/fraud-reports/${q.params.id}`, (req) => { G.markStep(req.ws.id, req.params.id, req.body.code, req.body.note, req.user); }, 'Step recorded with the time.'));
app.post('/fraud-reports/:id/close', act((q) => `/fraud-reports/${q.params.id}`, (req) => { G.closeIncident(req.ws.id, req.params.id, req.body, req.user); }, 'Report closed.'));

// ---------- supplier review ----------
app.get('/supplier-review', (req, res) => {
  const f = G.reviewSuppliers(req.ws.id), es = all('SELECT * FROM employees WHERE workspace_id = ? ORDER BY name', req.ws.id);
  const acct = suppliers(req).filter(v => v.bank_account);
  page(req, res, '/supplier-review', 'Supplier review', `<h1>Supplier review</h1><p class="sub">Fixed rules run over your whole supplier list. A weekly summary goes into the digest${req.ws.last_supplier_review ? `; last run ${esc(when(req.ws.last_supplier_review))}` : ''}.</p>
    <div class="card"><h2>${f.length} finding${f.length === 1 ? '' : 's'}</h2><table><tr><th>Supplier</th><th>Level</th><th>Finding</th><th>Why</th></tr>${f.map(x => `<tr><td><a href="/vendors/${x.vendor_id}">${esc(x.supplier)}</a></td><td>${sev(x.severity)}</td><td><span class="pill">${esc(x.code)}</span></td><td>${esc(x.message)}</td></tr>`).join('') || none(4, 'Nothing found.')}</table></div>
    <div class="grid g2"><div class="card"><h2>Record a re-check</h2><p class="small muted">Run your bank's name look-up again for an existing supplier, then record what it showed. A failed re-check puts payments on hold.</p><form method="post" action="/supplier-review/recheck"><label>Supplier</label><select name="vendor">${acct.map(v => `<option value="${v.id}">${esc(v.legal_name)} (${esc(S.mask(v.bank_account))})</option>`).join('')}</select>
    <div class="row"><div><label>Result</label><select name="result"><option value="MATCH">Name still matches</option><option value="MISMATCH">Different name, or account closed</option></select></div><div><label>How it was checked</label><input name="reference" required placeholder="Bank look-up reference"></div></div><p><button>Record</button></p></form></div>
    <div class="card"><h2>Employee details to compare (${es.length})</h2><p class="small muted">Used only to spot a supplier that shares an account, phone or email with an employee.</p>${can(req) ? `<form method="post" action="/supplier-review/employee"><div class="row"><div><label>Name</label><input name="name" required></div><div><label>Bank account</label><input name="bank_account"></div></div><div class="row"><div><label>Phone</label><input name="phone"></div><div><label>Email</label><input name="email" type="email"></div></div><p><button class="secondary">Add employee</button></p></form>` : ''}<table>${es.map(e => `<tr><td>${esc(e.name)}</td><td class="mono">${esc(S.mask(e.bank_account))}</td></tr>`).join('')}</table></div></div>`);
});
app.post('/supplier-review/recheck', act('/supplier-review', (req) => { G.recordRecheck(req.ws.id, req.body.vendor, req.body.result, req.body.reference, req.user); }, 'Re-check recorded.'));
app.post('/supplier-review/employee', act('/supplier-review', (req) => { G.addEmployee(req.ws.id, req.body, req.user); }, 'Employee added.'));

// ---------- risk signals ----------
app.get('/signals', (req, res) => {
  const rows = all('SELECT * FROM risk_signals WHERE workspace_id = ? ORDER BY id DESC LIMIT 200', req.ws.id), t = new Date().toISOString();
  page(req, res, '/signals', 'Risk signals', `<h1>Risk signals</h1><p class="sub">Warnings your bank, a fraud registry or a partner gave you about an account or phone number. PayeeLock is not connected to these registries: most are open only to banks and members, so record what they tell you, or have a partner send it through the API.</p>
    <div class="card"><form method="post" action="/signals"><div class="row3"><div><label>About a</label><select name="kind"><option value="ACCOUNT">Bank account</option><option value="PHONE">Phone number</option></select></div><div><label>Full number (stored only as a fingerprint)</label><input name="value" required></div><div><label>Risk level</label><select name="level"><option>MEDIUM</option><option>HIGH</option><option value="VERY_HIGH">VERY HIGH</option></select></div></div>
    <div class="row3"><div><label>Source</label><select name="source">${G.SIGNAL_SOURCES.map(s => `<option>${esc(s)}</option>`).join('')}</select></div><div><label>Reference</label><input name="reference"></div><div><label>Valid for (days)</label><input name="valid_days" type="number" min="1" max="730" value="180"></div></div><p><button>Add signal</button></p></form>
    <p class="small muted">Account: very high blocks payment, high holds it, medium is shown. Phone: high or very high makes a bank change high-risk, so it needs both a call and the supplier link.</p></div>
    <div class="card"><table><tr><th>What</th><th>Level</th><th>Source</th><th>Added</th><th>Until</th><th></th></tr>${rows.map(s => `<tr><td>${esc(s.kind.toLowerCase())} <span class="mono">${esc(s.masked)}</span></td><td>${sev({ MEDIUM: 'medium', HIGH: 'high', VERY_HIGH: 'critical' }[s.level])}</td><td class="small">${esc(s.source)}${s.reference ? `<br>${esc(s.reference)}` : ''}</td><td class="small">${esc(s.added_by)}<br>${esc(when(s.at))}</td><td class="small">${esc(s.expires_at.slice(0, 10))}</td><td>${s.removed_at ? `<span class="small muted">Removed by ${esc(s.removed_by)}: ${esc(s.removed_reason)}</span>` : s.expires_at < t ? '<span class="small muted">Expired</span>' : can(req) ? `<form method="post" action="/signals/${s.id}/remove"><input name="reason" placeholder="Why it is wrong" required><button class="secondary" style="margin-top:4px">Remove</button></form>` : ''}</td></tr>`).join('') || none(6, 'No signals.')}</table></div>`);
});
app.post('/signals', act('/signals', (req) => { G.addSignal(req.ws.id, req.body, req.user.email, 'user'); }, 'Signal added. Open requests were re-checked.'));
app.post('/signals/:id/remove', act('/signals', (req) => { G.removeSignal(req.ws.id, req.params.id, req.user, req.body.reason); }, 'Signal removed.'));

// ---------- shared blocklist ----------
app.get('/blocklist', (req, res) => {
  const es = all('SELECT * FROM network_bad_accounts WHERE workspace_id = ? ORDER BY created_at DESC', req.ws.id), ds = all('SELECT * FROM network_disputes WHERE workspace_id = ? ORDER BY id DESC', req.ws.id), t = new Date().toISOString();
  page(req, res, '/blocklist', 'Shared blocklist', `<h1>Shared blocklist</h1><p class="sub">Accounts your company blocked and shared with other PayeeLock customers as one-way fingerprints.</p>
    <div class="callout small"><b>Rules.</b> An account is shared only if the real supplier denied the change, or an approver blocked it with a written reason and a high or critical red flag. Entries expire after 12 months unless renewed. Anyone can ask for a correction at <a href="/dispute">/dispute</a>. The block stays while you review, and a person other than the one who added it decides.</div>
    <div class="card" style="margin-top:18px"><h2>Disputes</h2><table><tr><th>Account</th><th>From</th><th>Reason</th><th>Status</th><th></th></tr>${ds.map(d => `<tr><td class="mono">${esc(d.masked)}</td><td class="small">${esc(d.contact_email)}<br>${esc(when(d.created_at))}</td><td>${esc(d.reason)}</td><td>${V.badge(d.status, d.status === 'OPEN' ? 'hold' : 'muted')}${d.decided_by ? `<br><span class="small">${esc(d.decided_by)}: ${esc(d.decision_reason)}</span>` : ''}</td><td>${d.status === 'OPEN' && can(req) ? `<form method="post" action="/disputes/${d.id}"><input name="reason" placeholder="What you checked" required><p><button name="decision" value="correct" class="secondary">Correct (withdraw)</button> <button name="decision" value="uphold">Keep the block</button></p></form>` : ''}</td></tr>`).join('') || none(5)}</table></div>
    <div class="card"><h2>Entries</h2><table><tr><th>Account</th><th>Basis</th><th>Added by</th><th>Status</th><th></th></tr>${es.map(e => `<tr><td class="mono">${esc(e.masked || 'older entry')}${e.request_id ? `<br><a href="/requests/${e.request_id}">#${e.request_id}</a>` : ''}</td><td class="small">${esc((e.basis || 'before evidence rules').replace('_', ' ').toLowerCase())}<br>${esc(e.reason)}</td><td class="small">${esc(e.added_by)}<br>${esc(when(e.created_at))}</td><td>${e.status !== 'ACTIVE' ? V.badge('withdrawn', 'muted') : e.expires_at < t ? V.badge('expired', 'muted') : `${V.badge('active', 'block')}<br><span class="small">until ${esc(e.expires_at.slice(0, 10))}</span>`}</td><td>${e.status === 'ACTIVE' && can(req) ? `<form method="post" action="/blocklist/${e.hash}"><input name="reason" placeholder="Reason" required><p><button name="action" value="renew" class="secondary">Renew 12 months</button> <button name="action" value="withdraw" class="secondary">Withdraw</button></p></form>` : ''}</td></tr>`).join('') || none(5)}</table></div>`);
});
app.post('/blocklist/:hash', act('/blocklist', (req) => { G.decideEntry(req.ws.id, req.params.hash, req.user, req.body.action, req.body.reason); }, 'Entry updated.'));
app.post('/disputes/:id', act('/blocklist', (req) => { G.decideDispute(req.ws.id, req.params.id, req.user, req.body.decision, req.body.reason); }, 'Dispute decided.'));

// ---------- AI agent payments ----------
app.get('/agents', (req, res) => {
  const rows = all('SELECT a.*, v.legal_name FROM agent_approvals a JOIN vendors v ON v.id = a.vendor_id WHERE a.workspace_id = ? ORDER BY a.id DESC LIMIT 100', req.ws.id), t = new Date().toISOString();
  const checks = all('SELECT g.*, v.legal_name FROM gate_checks g LEFT JOIN vendors v ON v.id = g.vendor_id WHERE g.workspace_id = ? AND g.agent_id IS NOT NULL ORDER BY g.id DESC LIMIT 20', req.ws.id);
  page(req, res, '/agents', 'AI agent payments', `<h1>AI agent payments</h1><p class="sub">If an AI agent starts a payment to a new or changed payee, a person must first approve that payee, agent and amount. Each approval works once. Payees with a confirmed first payment do not need it.</p>
    ${can(req) ? `<div class="card"><form method="post" action="/agents"><div class="row"><div><label>Payee (verified account)</label><select name="vendor_id">${suppliers(req).filter(v => v.bank_account).map(v => `<option value="${v.id}">${esc(v.legal_name)} (${esc(S.mask(v.bank_account))})${v.first_payment_done ? '' : ' · new or changed'}</option>`).join('')}</select></div><div><label>Agent name (sent as agent_id)</label><input name="agent_id" required></div></div>
    <div class="row"><div><label>Largest amount (₹)</label><input name="max_amount" type="number" min="1" required></div><div><label>Valid for (hours)</label><input name="valid_hours" type="number" min="1" max="720" value="24"></div></div><p><button class="ok">Approve this payment</button></p></form></div>` : '<div class="card muted">Only approvers can approve agent payments.</div>'}
    <div class="card"><h2>Approvals</h2><table><tr><th>Payee</th><th>Agent</th><th>Up to</th><th>Approved by</th><th>Status</th><th></th></tr>${rows.map(a => { const live = !a.used_at && !a.revoked_at && a.expires_at > t; return `<tr><td>${esc(a.legal_name)} <span class="mono">${esc(a.masked)}</span></td><td>${esc(a.agent_id)}</td><td>${inr(a.max_amount)}</td><td class="small">${esc(a.signed_by)}<br>${esc(when(a.signed_at))}</td><td class="small">${a.used_at ? `Used ${esc(when(a.used_at))}: ${esc(a.used_reference)}, ${inr(a.used_amount)}` : a.revoked_at ? 'Revoked' : live ? `Valid until ${esc(when(a.expires_at))}` : 'Expired'}</td><td>${live && can(req) ? `<form method="post" action="/agents/${a.id}/revoke"><button class="secondary">Revoke</button></form>` : ''}</td></tr>`; }).join('') || none(6)}</table></div>
    <div class="card"><h2>Recent checks by agents</h2><table><tr><th>When</th><th>Agent</th><th>Supplier</th><th>Amount</th><th>Decision</th></tr>${checks.map(c => `<tr><td class="small">${esc(when(c.at))}</td><td>${esc(c.agent_id)}</td><td>${esc(c.legal_name)}</td><td>${inr(c.amount)}</td><td>${V.decisionBadge(c.decision)}</td></tr>`).join('') || none(5)}</table><p class="small muted">The agent names itself through the API, so your payment platform must send agent_id for every payment an agent starts.</p></div>`);
});
app.post('/agents', act('/agents', (req) => { G.signAgentApproval(req.ws.id, req.body, req.user); }, 'Approved. It works once.'));
app.post('/agents/:id/revoke', act('/agents', (req) => { G.revokeAgentApproval(req.ws.id, req.params.id, req.user); }, 'Approval revoked.'));

// ---------- results ----------
const show = (v, unit) => (v === null ? '<span class="muted">No data yet</span>' : `<b>${v}${unit}</b>`);
function resultsTable(r) {
  const rows = [
    ['Verification coverage', show(r.coverage_pct, '%'), 'Approved bank changes that have a logged supplier confirmation', 'Target 100% (our own target)'],
    ['Time to verify', show(r.hours_to_verify, ' hours'), 'Middle value, from hold to approval', 'Our own target: within one business day'],
    ['Holds that were fraud', show(r.hold_precision_pct, '%'), 'Blocked as fraud ÷ all decided holds', 'No public business benchmark found'],
    ['Holds that were genuine', show(r.legitimate_hold_pct, '%'), 'Approved ÷ all decided holds', 'No public business benchmark found'],
    ['Changes stopped', show(r.stopped_pct, '%'), 'Blocked or rejected ÷ all decided holds', 'No like-for-like figure found'],
    ['Fraud caught before payment', show(r.catch_pct, '%'), 'Blocked ÷ (blocked + fraud reports where money was sent)', 'Missed fraud counts only if someone reports it'],
    ['Money recovered', show(r.recovery_pct, '%'), 'Recovered ÷ lost, closed fraud reports', 'Brazil\'s original Pix return process: 9.3% on average in 2025'],
    ['Time to recall', show(r.hours_to_recall, ' hours'), 'Middle value, from discovery to recall request', 'As fast as possible'],
    ['Detection lag', show(r.detection_days, ' days'), 'Middle value, from payment to discovery', 'Shorter is better'],
  ];
  return `<table><tr><th>Measure</th><th>Result</th><th>How it is counted</th><th>To compare</th></tr>${rows.map(x => `<tr><td>${x[0]}</td><td>${x[1]}</td><td class="small">${x[2]}</td><td class="small">${x[3]}</td></tr>`).join('')}</table>`;
}
app.get('/results', (req, res) => {
  const r = G.results([req.ws.id]);
  page(req, res, '/results', 'Results', `<h1>How well your controls work</h1><p class="sub">From ${r.changes} bank changes (${r.closed} decided, ${r.open} open) and your fraud reports.</p><div class="card">${resultsTable(r)}</div><p class="small muted">Turn on "public benchmark" in <a href="/settings">Policy</a> to add your figures, without your name, to the <a href="/benchmark">public benchmark</a>.</p>`);
});
pub.get('/benchmark', (req, res) => {
  const b = G.publicBenchmark();
  res.send(V.layout({ title: 'Supplier payment fraud benchmark', body: `<div class="card" style="max-width:960px;margin:0 auto"><h1>Supplier payment fraud benchmark</h1><p class="sub">Combined figures from companies that chose to share. No company is named.</p>${b.ready ? `<p>${b.companies} companies, ${b.results.changes} bank changes.</p>${resultsTable(b.results)}` : `<p>Not published yet. It appears once ${b.needed} companies with decided bank changes have opted in, so that no single company can be identified.</p>`}</div>` }));
});

// ---------- compliance ----------
app.get('/compliance', (req, res) => {
  const d = G.complianceData(req.ws.id), r = (k, v) => `<tr><th>${k}</th><td>${v}</td></tr>`;
  const rows = {
    NACHA: r('Payments checked before release', d.gate_checks) + r('Held or blocked', d.gate_stopped) + r('Bank changes reviewed', d.changes) + r('Blocked as fraud', d.blocked) + r('Fraud reports', d.reports) + r('Outside risk signals recorded', d.signals),
    EU_NAME: r('Match', d.names.match) + r('Close match', d.names.close) + r('No match', d.names.none) + r('Bank could not say', d.names.unavailable) + r('Waiting for the bank', d.names.pending) + r('No check recorded', d.names.not_done),
    AU_SPF: r('Prevent: bank changes held first', d.changes) + r('Detect: payments held or blocked', d.gate_stopped) + r('Disrupt: accounts blocked', d.blocked) + r('Report: fraud reports', d.reports) + r('Outside risk signals recorded', d.signals),
  };
  page(req, res, '/compliance', 'Compliance', `<div class="sp"><h1>Compliance records</h1><button class="noprint secondary" onclick="window.print()">Print / save as PDF</button></div><p class="sub">${esc(req.ws.name)}, ${esc(d.from)} to ${esc(d.to)}. These are records of what was done, not legal advice and not proof of compliance. Ask your bank or lawyer which rules apply to you.</p>
    ${Object.entries(G.PACKS).map(([k, p]) => { const last = d.reviews.find(x => x.pack === k); return `<div class="card"><h2>${esc(p.title)}</h2><p><b>Who:</b> ${esc(p.who)}.<br><b>What:</b> ${esc(p.rule)} <a href="${p.source}" target="_blank" rel="noopener">Source</a></p><table>${rows[k]}${r('Last review signed', last ? `${esc(when(last.at))} by ${esc(last.reviewed_by)}: ${esc(last.notes)}<br>Next due ${esc(last.next_due.slice(0, 10))}` : 'Never')}</table>
    ${can(req) ? `<form class="noprint" method="post" action="/compliance/${k}"><label>Annual review: what you checked and changed</label><input name="notes" required><p><button class="secondary">Sign review</button></p></form>` : ''}</div>`; }).join('')}`);
});
app.post('/compliance/:pack', act('/compliance', (req) => { G.recordReview(req.ws.id, req.params.pack, req.body.notes, req.user); }, 'Review signed.'));

// ---------- supplier passcode, contact checks, cross-border check ----------
app.post('/vendors/:id/passcode', act((q) => `/vendors/${q.params.id}`, (req) => { G.setPasscode(req.ws.id, req.params.id, req.body.passcode, req.user); }, 'Passcode saved as a one-way code. Give it to the supplier in person or by phone, never by email.'));
app.post('/contact-changes/:id/check', (req, res) => {
  const c = get('SELECT vendor_id FROM contact_changes WHERE id = ? AND workspace_id = ?', Number(req.params.id), req.ws.id);
  act(c ? `/vendors/${c.vendor_id}` : '/vendors', () => { G.logContactCheck(req.ws.id, req.params.id, req.body, req.user); }, 'Check recorded.')(req, res);
});
app.post('/requests/:id/cross-border', act((q) => `/requests/${q.params.id}`, (req) => { S.recordCrossBorderCheck(req.ws.id, req.params.id, req.body, req.user); }, 'Cross-border check recorded.'));

app.post('/requests/:id/chase', async (req, res) => {
  const u = `/requests/${req.params.id}`;
  try { const m = await S.sendChase(req.ws.id, req.params.id, req.user.email, 'user'); go(res, u, 'ok', m.sent ? 'Question sent.' : 'Question prepared. Email sending is off, so copy it from Outbox.'); }
  catch (e) { if (!(e instanceof S.RuleError)) console.error(e); go(res, u, 'err', e instanceof S.RuleError ? e.message : 'Something went wrong.'); }
});

// ---------- public answer page for the bank or provider ----------
pub.get('/bank-check/:token', (req, res) => {
  const x = S.chaseByToken(req.params.token);
  const note = req.query.err ? `<div class="msg err">${esc(req.query.err)}</div>` : req.query.ok ? '<div class="msg ok">Thank you. Your answer was received.</div>' : '';
  if (!x || x.r.chase_answer) return res.status(x || note ? 200 : 404).send(V.layout({ title: 'Account check', body: `<div class="card login"><h1>Account check</h1>${note || '<p>This question is closed. No answer is needed.</p>'}</div>` }));
  res.send(V.layout({ title: 'Account check', body: `<div class="card login" style="max-width:560px"><h1>Is the account check available yet?</h1><p class="sub">${esc(x.workspace.name)} is waiting for your answer. Reference ${esc(x.r.name_check_reference)}.</p>${note}
  <table><tr><th>Account holder</th><td>${esc(x.vendor.legal_name)}</td></tr><tr><th>Account ending</th><td class="mono">${esc(x.r.new_account.slice(-4))}</td></tr><tr><th>Bank country</th><td>${esc(x.r.new_bank_country || x.vendor.country)}</td></tr></table>
  <form method="post"><label>Answer</label><select name="code"><option value="PENDING">Not available yet</option><option value="MTCH">Name matches</option><option value="MBAM">Close match</option><option value="NMTC">Name does not match</option><option value="CLOSED">Account closed or not found</option><option value="INCOMPLETE">Details are incomplete</option><option value="REFUSED">We cannot share this</option><option value="NOAP">We cannot check this account</option></select>
  <label>Account name, if you can share it</label><input name="name"><label>Your name and team</label><input name="responder" required><p><button>Send answer</button></p></form></div>` }));
});
pub.post('/bank-check/:token', act((q) => `/bank-check/${encodeURIComponent(q.params.token)}`, (req) => { S.answerChase(req.params.token, req.body); }, '1'));

// ---------- public dispute form ----------
const hits = new Map();
pub.get('/dispute', (req, res) => res.send(V.layout({ title: 'Ask for a correction', body: `<div class="card login" style="max-width:560px"><h1>Ask for a correction</h1><p class="sub">If you own an account that was reported as fraudulent by mistake, tell us here. The company that reported it will review it. The report stays in place until then.</p>
  ${req.query.ok ? '<div class="msg ok">Received. If this account is on the list, each company that reported it will review your request.</div>' : ''}${req.query.err ? `<div class="msg err">${esc(req.query.err)}</div>` : ''}
  <form method="post" action="/dispute"><label>Account number</label><input name="account" required autocomplete="off"><label>Your email</label><input name="email" type="email" required><label>Why the report is wrong</label><textarea name="reason" required></textarea><p><button>Send</button></p></form></div>` })));
pub.post('/dispute', (req, res) => {
  const n = (hits.get(req.ip) || 0) + 1; hits.set(req.ip, n); setTimeout(() => hits.set(req.ip, Math.max(0, (hits.get(req.ip) || 1) - 1)), 3600000).unref();
  if (n > 5) return go(res, '/dispute', 'err', 'Too many requests. Try again in an hour.');
  try { G.raiseDispute(req.body.account, req.body.email, req.body.reason); go(res, '/dispute', 'ok', '1'); }
  catch (e) { if (!(e instanceof S.RuleError)) console.error(e); go(res, '/dispute', 'err', e instanceof S.RuleError ? e.message : 'Something went wrong.'); }
});

module.exports = { pub, app };
