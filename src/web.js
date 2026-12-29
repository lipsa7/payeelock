// Web app: where people review, edit, verify and approve what Claude logged.
const crypto = require('crypto');
const express = require('express');
const { all, get, run, now, audit } = require('./db');
const S = require('./service');
const R = require('./rules');
const V = require('./views');
const { esc, inr, when } = V;
const I = require('./integrations');
const C = require('./compliance');
const W2 = require('./web2');
const W3 = require('./web3');
const G = require('./safeguards');

const router = express.Router();

// ---------- auth ----------
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 32).toString('hex'); }

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return out;
}

function loadUser(req, res, next) {
  req.lang = parseCookies(req).pl_lang === 'hi' ? 'hi' : 'en';
  const token = parseCookies(req).pl_session;
  if (token) {
    const s = get('SELECT * FROM sessions WHERE token = ?', token);
    if (s) {
      const u = get('SELECT id, email, name FROM users WHERE id = ?', s.user_id);
      const memberships = all('SELECT w.*, m.role FROM memberships m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ? ORDER BY w.id', u.id);
      const current = memberships.find(m => m.id === s.workspace_id) || memberships[0];
      if (u && current) {
        req.user = { ...u, role: current.role };
        req.ws = S.workspace(current.id);
        req.workspaces = memberships;
        req.sessionToken = token;
      }
    }
  }
  next();
}

function requireUser(req, res, next) {
  if (!req.user) return res.redirect('/login');
  next();
}

function page(req, res, opts) {
  const flash = req.query.ok ? { type: 'ok', text: req.query.ok } : req.query.err ? { type: 'err', text: req.query.err } : null;
  res.send(V.layout({ user: req.user, workspaces: req.workspaces, ws: req.ws, flash, lang: req.lang, ...opts }));
}
const T = (req, text) => V.t(req.lang, text);

const back = (res, url, ok, err) => res.redirect(`${url}${url.includes('?') ? '&' : '?'}${ok ? 'ok=' + encodeURIComponent(ok) : 'err=' + encodeURIComponent(err)}`);

function act(fn, okMsg, urlFn) {
  return (req, res) => {
    const url = urlFn ? urlFn(req) : req.get('referer') || '/';
    const clean = url.replace(/[?&](ok|err)=[^&]*/g, '');
    try { const r = fn(req, res); if (res.headersSent) return; back(res, typeof r === 'string' ? r : clean, typeof okMsg === 'function' ? okMsg(r) : okMsg); }
    catch (e) { if (e instanceof S.RuleError) return back(res, clean, null, e.message); console.error(e); back(res, clean, null, 'Something went wrong.'); }
  };
}

router.use(loadUser);
router.get('/lang/:code', (req, res) => {
  res.setHeader('Set-Cookie', `pl_lang=${req.params.code === 'hi' ? 'hi' : 'en'}; Path=/; Max-Age=31536000; SameSite=Lax`);
  res.redirect(req.get('referer') || '/');
});
router.use(W2.pub);
router.use(W3.pub);

router.get('/login', (req, res) => {
  const err = req.query.err ? `<div class="msg err">${esc(req.query.err)}</div>` : '';
  res.send(V.layout({ title: 'Log in', body: `<div class="login card"><h1>PayeeLock</h1><p class="sub">No supplier bank change gets paid until it's held, confirmed with the real supplier, approved by a second person and logged.</p>${err}
  <form method="post" action="/login"><label>Email</label><input name="email" type="email" required autofocus><label>Password</label><input name="password" type="password" required>
  <p><button>Log in</button></p></form>
  <div class="callout small"><b>Demo logins</b> (password <span class="mono">demo1234</span>):<br>
  <span class="mono">priya@shaktiauto.in</span> — AP clerk (logs callbacks)<br>
  <span class="mono">arjun@shaktiauto.in</span> — Finance controller (approves)<br>
  <span class="mono">meera@kapoorandco.in</span> — CA firm partner (sees two client companies)</div></div>` }));
});

router.post('/login', (req, res) => {
  const u = get('SELECT * FROM users WHERE lower(email) = lower(?)', (req.body.email || '').trim());
  if (!u || hashPw(req.body.password || '', u.pw_salt) !== u.pw_hash) return res.redirect('/login?err=' + encodeURIComponent('Wrong email or password'));
  const token = crypto.randomBytes(24).toString('base64url');
  const m = get('SELECT workspace_id FROM memberships WHERE user_id = ? ORDER BY workspace_id LIMIT 1', u.id);
  run('INSERT INTO sessions (token, user_id, workspace_id, created_at) VALUES (?,?,?,?)', token, u.id, m ? m.workspace_id : null, now());
  res.setHeader('Set-Cookie', `pl_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
  res.redirect('/');
});

router.post('/logout', (req, res) => {
  if (req.sessionToken) run('DELETE FROM sessions WHERE token = ?', req.sessionToken);
  res.setHeader('Set-Cookie', 'pl_session=; Path=/; Max-Age=0');
  res.redirect('/login');
});

router.post('/switch', requireUser, (req, res) => {
  const id = Number(req.body.workspace_id);
  if (req.workspaces.some(w => w.id === id)) run('UPDATE sessions SET workspace_id = ? WHERE token = ?', id, req.sessionToken);
  res.redirect('/');
});

// ---------- supplier confirmation link (public, no login) ----------
router.get('/c/:token', (req, res) => {
  const info = S.confirmLinkInfo(req.params.token);
  if (!info) return res.status(404).send(V.layout({ title: 'Not found', body: '<div class="card login"><h1>Link not found</h1></div>' }));
  const { link, request, vendor, workspace } = info;
  const done = link.responded_at ? `<div class="msg ${link.response === 'CONFIRMED' ? 'ok' : 'err'}">Response recorded: ${esc(link.response)} on ${esc(when(link.responded_at))}. Thank you.</div>` : '';
  res.send(V.layout({ title: 'Confirm bank details', body: `<div class="card login" style="max-width:560px">
    <h1>Did you request this change? <span class="muted" style="font-size:18px">/ क्या आपने यह बदलाव माँगा है?</span></h1>
    <p class="sub"><b>${esc(workspace.name)}</b> received a request to pay <b>${esc(vendor.legal_name)}</b> into a new bank account. This link was sent to the address they hold on file for you (${esc(link.sent_to)}).</p>
    <table><tr><th>New account</th><td class="mono">${esc(S.mask(request.new_account))}</td></tr><tr><th>Bank code</th><td class="mono">${esc(request.new_routing)}</td></tr>
    <tr><th>Bank country</th><td>${esc(request.new_bank_country)}</td></tr><tr><th>Account name</th><td>${esc(request.new_account_name)}</td></tr><tr><th>Requested</th><td>${esc(when(request.received_at))}</td></tr></table>
    ${done || `<form method="post"><label>Your name / आपका नाम</label><input name="name" required>
    <p class="sp"><button class="ok" name="response" value="CONFIRMED">Yes, we requested this / हाँ, हमने माँगा</button><button class="danger" name="response" value="DENIED">No, we did not / नहीं, हमने नहीं माँगा</button></p></form>
    <p class="small muted">If you did not request it, someone may be impersonating you. Choosing "No" blocks payment to this account.<br>अगर आपने यह नहीं माँगा, तो कोई आपके नाम से धोखा कर रहा हो सकता है। "नहीं" चुनने पर इस खाते में भुगतान रुक जाएगा।</p>`}</div>` }));
});

router.post('/c/:token', (req, res) => {
  try { S.respondConfirmLink(req.params.token, req.body.response, req.body.name); } catch (e) { if (!(e instanceof S.RuleError)) console.error(e); }
  res.redirect(`/c/${req.params.token}`);
});

router.use(requireUser);
router.use(W2.app);
router.use(W3.app);

// ---------- dashboard ----------
router.get('/', (req, res) => {
  const ws = req.ws.id;
  const risk = S.pendingRisks(ws, 7);
  const vendors = get('SELECT count(*) AS c FROM vendors WHERE workspace_id = ?', ws).c;
  const recent = all('SELECT * FROM audit WHERE workspace_id = ? ORDER BY id DESC LIMIT 8', ws);
  const ns = risk.north_star;
  page(req, res, { title: 'Dashboard', active: 'home', body: `
    <h1>${esc(req.ws.name)}</h1><p class="sub">Supplier bank changes held until confirmed with the real supplier and approved by a second person.</p>
    <div class="grid g4">
      <div class="card"><div class="kpi">${risk.held_changes.length}<small>${T(req, 'bank changes on hold')}</small></div></div>
      <div class="card"><div class="kpi">${risk.payments_at_risk.length}<small>invoices due in 7 days the gate won't allow</small></div></div>
      <div class="card"><div class="kpi">${risk.blocked_last_7_days}<small>${T(req, 'blocked as fraud, last 7 days')}</small></div></div>
      <div class="card"><div class="kpi">${ns.approved_last_7_days ? Math.round(100 * ns.approved_with_logged_out_of_band_confirmation / ns.approved_last_7_days) + '%' : '—'}<small>approved changes with logged supplier confirmation</small></div></div>
    </div>
    <div class="grid g3">
      <div class="card"><div class="kpi">${risk.invoice_deadlines.length}<small><a href="/invoices">invoice deadlines (MSME 45-day, GST 180-day)</a></small></div></div>
      <div class="card"><div class="kpi">${risk.tax_documents_expiring_60d.length}<small><a href="/tax">tax-residency papers expiring in 60 days</a></small></div></div>
      <div class="card"><div class="kpi">${risk.pending_contact_changes}<small>contact-detail changes waiting for a second person</small></div></div>
      <div class="card"><div class="kpi">${risk.open_fraud_reports}<small><a href="/fraud-reports">open fraud reports</a></small></div></div>
      <div class="card"><div class="kpi">${risk.supplier_review_findings}<small><a href="/supplier-review">supplier review findings</a></small></div></div>
      <div class="card"><div class="kpi">${risk.open_blocklist_disputes}<small><a href="/blocklist">blocklist disputes to review</a></small></div></div>
    </div>
    <div class="card"><div class="sp"><h2>${T(req, 'Needs action')}</h2><a href="/requests">All bank changes →</a></div>
    ${risk.held_changes.length ? `<table><tr><th>#</th><th>Supplier</th><th>Risk</th><th>Red flags</th><th>Waiting for</th><th>Source</th><th>Age</th></tr>
      ${risk.held_changes.map(h => `<tr><td><a href="/requests/${h.id}">#${h.id}</a></td><td><a href="/requests/${h.id}">${esc(h.supplier)}</a></td><td>${V.riskBadge(h.risk)}</td>
      <td class="small">${h.flags.map(f => `<span class="pill">${esc(f)}</span>`).join(' ')}</td><td class="small">${h.waiting_for.map(w => esc(w.replace(/_/g, ' ').toLowerCase())).join('<br>')}</td>
      <td>${V.sourceBadge(h.source)}</td><td class="small">${h.age_hours}h</td></tr>`).join('')}</table>` : '<p class="muted">Nothing on hold.</p>'}</div>
    <div class="grid g2">
      <div class="card"><h2>${T(req, 'Payments at risk this week')}</h2>${risk.payments_at_risk.length ? `<table><tr><th>Invoice</th><th>Supplier</th><th>Amount</th><th>Due</th><th>Gate</th></tr>${risk.payments_at_risk.map(p => `<tr><td>${esc(p.invoice)}</td><td>${esc(p.supplier)}</td><td>${inr(p.amount)}</td><td>${esc(p.due_date)}</td><td>${V.decisionBadge(p.gate)}</td></tr>`).join('')}</table>` : '<p class="muted">None.</p>'}</div>
      <div class="card"><h2>${T(req, 'Recent activity')}</h2><ul class="timeline small">${recent.map(a => `<li><b>${esc(a.actor)}</b> ${esc(a.action.replace('.', ' · ').replace(/_/g, ' '))} ${a.entity === 'change_request' ? `<a href="/requests/${a.entity_id}">#${a.entity_id}</a>` : ''} <span class="muted">${esc(when(a.at))}</span></li>`).join('')}</ul><a href="/activity">Full audit log →</a></div>
    </div>
    <p class="small muted">${vendors} suppliers in the vendor master · <a href="/connect">Connect your Claude</a></p>` });
});


// ---------- CA firm: all clients at a glance ----------
router.get('/firm', (req, res) => {
  const rows = req.workspaces.map(w => {
    const d = S.pendingRisks(w.id, 7);
    const crit = d.held_changes.filter(h => ['critical', 'high'].includes(h.risk)).length;
    return { w, held: d.held_changes.length, crit, atRisk: d.payments_at_risk.length, blocked: d.blocked_last_7_days, ns: d.north_star };
  });
  page(req, res, { title: 'All clients', active: 'firm', body: `<h1>All client companies</h1><p class="sub">One view across every company you look after. Switch company from the top-right menu to act on one.</p>
    <div class="card"><table><tr><th>Company</th><th>Your role</th><th>On hold</th><th>High / critical</th><th>Payments at risk (7d)</th><th>Blocked as fraud (7d)</th><th>Approved with supplier confirmation (7d)</th></tr>
    ${rows.map(x => `<tr><td><form method="post" action="/switch" class="inline"><input type="hidden" name="workspace_id" value="${x.w.id}"><button class="secondary" style="padding:3px 10px">${esc(x.w.name)}</button></form></td><td>${esc(x.w.role)}</td><td>${x.held}</td><td>${x.crit ? V.badge(String(x.crit), 'block') : '0'}</td><td>${x.atRisk}</td><td>${x.blocked}</td><td>${x.ns.approved_with_logged_out_of_band_confirmation} / ${x.ns.approved_last_7_days}</td></tr>`).join('')}</table></div>
    <p class="small muted">CA firm plan: ₹9,999/year, unlimited client companies.</p>` });
});

// ---------- requests ----------
router.get('/requests', (req, res) => {
  const status = req.query.status || '';
  const rows = all(`SELECT cr.*, v.legal_name FROM change_requests cr JOIN vendors v ON v.id = cr.vendor_id WHERE cr.workspace_id = ? ${status ? 'AND cr.status = ?' : ''} ORDER BY cr.id DESC`, ...(status ? [req.ws.id, status] : [req.ws.id]));
  page(req, res, { title: 'Bank changes', active: 'requests', body: `<h1>Bank-detail changes</h1><p class="sub">Every new or changed supplier account starts on HOLD.</p>
    <p>${['', 'HOLD', 'APPROVED', 'BLOCKED', 'REJECTED'].map(s => `<a class="btn ${status === s ? '' : 'secondary'}" style="margin-right:6px" href="/requests${s ? '?status=' + s : ''}">${s || 'All'}</a>`).join('')}</p>
    <div class="card"><table><tr><th>#</th><th>Supplier</th><th>New account</th><th>Status</th><th>Risk</th><th>Source</th><th>Logged</th></tr>
    ${rows.map(r => `<tr><td><a href="/requests/${r.id}">#${r.id}</a></td><td>${esc(r.legal_name)}</td><td class="mono">${esc(S.mask(r.new_account))} ${esc(r.new_bank_country || '')}</td><td>${V.statusBadge(r.status)}</td><td>${V.riskBadge(r.risk)}</td><td>${V.sourceBadge(r.source)}</td><td class="small">${esc(when(r.created_at))}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No requests.</td></tr>'}</table></div>` });
});

router.get('/requests/:id', (req, res) => {
  let r;
  try { r = S.getRequest(req.ws.id, req.params.id); } catch { return res.status(404).send('Not found'); }
  const v = r.vendor;
  const open = r.status === 'HOLD';
  const isApprover = S.APPROVER_ROLES.has(req.user.role);
  const loggers = new Set([...r.callbacks.map(c => c.logged_by), ...r.links.map(l => l.created_by)]);
  const sodBlock = r.requested_by === req.user.email ? 'You logged this request, so you cannot approve it.' : loggers.has(req.user.email) ? 'You did the supplier confirmation, so a different person must approve.' : !isApprover ? 'Your role cannot approve bank changes.' : '';
  const base = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || `${req.protocol}://${req.get('host')}`;
  page(req, res, { title: `Request #${r.id}`, active: 'requests', body: `
    <div class="sp"><div><h1>Bank change #${r.id}: ${esc(v.legal_name)}</h1><p class="sub">${V.statusBadge(r.status)} ${V.riskBadge(r.risk)} ${V.sourceBadge(r.source)} · logged by ${esc(r.requested_by)} · ${esc(when(r.created_at))}</p></div>
    <div class="noprint"><a class="btn secondary" href="/requests/${r.id}/evidence">Evidence pack</a></div></div>
    ${r.status !== 'HOLD' ? `<div class="msg ${r.status === 'APPROVED' ? 'ok' : 'err'}">${esc(r.status)} by ${esc(r.decided_by)} on ${esc(when(r.decided_at))}${r.decision_reason ? ` — ${esc(r.decision_reason)}` : ''}</div>` : ''}
    <div class="grid g2">
      <div>
        <div class="card"><h2>${T(req, 'Red flags (fixed rules)')}</h2>${r.flags.length ? r.flags.map(f => `<div class="flag ${esc(f.severity)}"><code>${esc(f.code)}</code> · ${esc(f.severity)}<br>${esc(f.message)}</div>`).join('') : '<p class="muted">No rule fired.</p>'}</div>
        ${open ? `<div class="card"><h2>${T(req, 'Before anyone can approve')}</h2>${r.missing.length ? r.missing.map(m => `<div class="need">${esc(m.message)}</div>`).join('') : '<div class="msg ok">All checks complete. A second person can approve.</div>'}</div>` : ''}
        <div class="card"><h2>${T(req, 'Requested change')}</h2>
          <table><tr><th></th><th>On file now</th><th>Requested</th></tr>
          <tr><th>Account</th><td class="mono">${esc(S.mask(v.bank_account)) || '—'}</td><td class="mono">${esc(r.new_account)}</td></tr>
          <tr><th>Bank code</th><td class="mono">${esc(v.bank_routing) || '—'}</td><td class="mono">${esc(r.new_routing)}</td></tr>
          <tr><th>Bank country</th><td>${esc(v.bank_country) || '—'}</td><td>${esc(r.new_bank_country)}</td></tr>
          <tr><th>Account name</th><td>${esc(v.bank_account_name) || '—'}</td><td>${esc(r.new_account_name)}</td></tr>
          <tr><th>Sender</th><td class="small">domains on file: ${esc(v.email_domains)}</td><td class="mono">${esc(r.sender_email)}</td></tr>
          <tr><th>Reason given</th><td></td><td>${esc(r.claimed_reason)}</td></tr>
          ${r.account_opened_on ? `<tr><th>Account opened on</th><td></td><td>${esc(r.account_opened_on)}</td></tr>` : ''}
          ${r.amount_mentioned ? `<tr><th>Amount mentioned</th><td></td><td>${inr(r.amount_mentioned)}</td></tr>` : ''}
          ${r.einvoice_id || v.einvoice_id ? `<tr><th>E-invoice ID</th><td class="mono">${esc(v.einvoice_id)}</td><td class="mono">${esc(r.einvoice_id)}</td></tr>` : ''}</table>
          ${open ? `<details class="noprint"><summary>Edit what Claude extracted</summary><form method="post" action="/requests/${r.id}/edit">
            <div class="row"><div><label>New account</label><input name="new_account" value="${esc(r.new_account)}"></div><div><label>IFSC / SWIFT</label><input name="new_routing" value="${esc(r.new_routing)}"></div></div>
            <div class="row3"><div><label>Bank country</label><input name="new_bank_country" value="${esc(r.new_bank_country)}"></div><div><label>Account name</label><input name="new_account_name" value="${esc(r.new_account_name)}"></div><div><label>Bank name</label><input name="new_bank_name" value="${esc(r.new_bank_name)}"></div></div>
            <div class="row"><div><label>Sender email</label><input name="sender_email" value="${esc(r.sender_email)}"></div><div><label>Amount mentioned (₹)</label><input name="amount_mentioned" value="${esc(r.amount_mentioned)}"></div></div>
            <div class="row"><div><label>Reason given</label><input name="claimed_reason" value="${esc(r.claimed_reason)}"></div><div><label>E-invoice sender ID</label><input name="einvoice_id" value="${esc(r.einvoice_id)}"></div></div>
            <label>New account opened on (if the bank told you)</label><input name="account_opened_on" type="date" value="${esc(r.account_opened_on)}">
            <p><button>Save and re-run rules</button> <span class="small muted">Changing bank fields resets earlier confirmations.</span></p></form></details>` : ''}
        </div>
        ${r.raw_email ? `<div class="card"><h2>Original message <span class="small muted">(untrusted, kept as evidence)</span></h2><pre class="email">${esc(r.raw_email)}</pre><p class="small muted mono">SHA-256 ${esc(r.raw_email_sha256)}</p></div>` : ''}
      </div>
      <div>
        <div class="card"><h2>${T(req, '1 · Bank name look-up')}</h2>
          <p class="small muted">Use your bank's free beneficiary name look-up (RBI NEFT/RTGS, mandatory since 1 Apr 2025) or Confirmation of Payee, then record what it showed. The rule exists because the look-up alone lets you pay anyway.</p>
          <p>Current: <b>${esc(r.name_lookup.replace('_', ' '))}</b>${r.name_lookup_name ? ` — "${esc(r.name_lookup_name)}"` : ''} ${r.name_lookup_by ? `<span class="small muted">by ${esc(r.name_lookup_by)}</span>` : ''}${r.name_check_reference ? `<br><span class="small">Cross-border check ${esc(r.name_check_code)} · ${esc(r.name_check_reference)}</span>` : ''}</p>
          <p class="small muted">Match: go on. Close match: needs both a call and the supplier link, and the approver must write why. No match: cannot be approved.</p>
          ${open ? `<form method="post" action="/requests/${r.id}/lookup"><div class="row"><div><label>Result</label><select name="result"><option value="MATCH">Name matches supplier</option><option value="CLOSE_MATCH">Close match</option><option value="MISMATCH">Different name shown</option><option value="UNAVAILABLE">Bank could not show a name</option></select></div><div><label>Name the bank showed</label><input name="name"></div></div><p><button class="secondary">Record result</button></p></form>
          <form method="post" action="/requests/${r.id}/namecheck"><button class="secondary">Run automated name check</button> <span class="small muted">${(() => { const c = I.creditsThisMonth(req.ws.id); return `${c.used} used this month; ${c.free} free, then ₹${c.price_inr} each.${process.env.CASHFREE_CLIENT_ID ? '' : ' Demo mode: simulated bank response.'}`; })()}</span></form>
          ${r.name_lookup === 'PENDING' ? (() => { const a = r.chase_answer ? JSON.parse(r.chase_answer) : null; return a ? `<div class="need"><b>The bank answered: ${esc(a.code)}</b>${a.name ? `, name "${esc(a.name)}"` : ''}, from ${esc(a.responder)} at ${esc(r.chase_email)}, ${esc(when(r.chase_answered_at))}.<br><span class="small">It does not count until you check it and record it.</span><form method="post" action="/requests/${r.id}/cross-border"><input type="hidden" name="code" value="${esc(a.code)}"><input type="hidden" name="name" value="${esc(a.name)}"><input type="hidden" name="reference" value="${esc(r.name_check_reference)}"><button class="secondary">Checked: record this answer</button></form></div>`
            : `<div class="need">On hold: waiting for the bank abroad.${r.chase_email ? ` Asking ${esc(r.chase_email)} ${req.ws.chase_hours ? `every ${req.ws.chase_hours} hours` : 'only when you press the button'}. Follow-ups sent: ${r.chase_count} of ${S.MAX_CHASES}.<form method="post" action="/requests/${r.id}/chase"><button class="secondary">Ask again now</button></form>` : ' Add the bank or provider\'s email below to have PayeeLock ask automatically.'}</div>`; })() : ''}
          <details ${(r.new_bank_country || v.country) !== 'IN' ? 'open' : ''}><summary>Cross-border account check (Swift, iPiD or your bank)</summary><form method="post" action="/requests/${r.id}/cross-border">
          <div class="row"><div><label>Answer from the supplier's bank</label><select name="code"><option value="PENDING">Asked, waiting for an answer</option><option value="MTCH">MTCH: match</option><option value="MBAM">MBAM: close match</option><option value="NMTC">NMTC: no match</option><option value="NOAP">NOAP: bank cannot say</option><option value="CLOSED">Account closed or not found</option><option value="INCOMPLETE">Details incomplete</option><option value="REFUSED">Bank refused to answer</option><option value="TIMEOUT">No answer in time</option></select></div><div><label>Name the bank gave, if any</label><input name="name"></div></div>
          <label>Provider and reference</label><input name="reference" required value="${esc(r.name_check_reference)}">
          <label>If waiting: bank or provider's email for automatic follow-ups</label><input name="chase_email" type="email" value="${esc(r.chase_email)}" placeholder="Leave blank to follow up yourself"><p><button class="secondary">Record check</button></p></form><p class="small muted">Run the check in your provider's own screen and record the answer here. PayeeLock is not connected to Swift or iPiD yet.</p></details>` : ''}
        </div>
        <div class="card"><h2>${T(req, '2 · Confirm with the real supplier')}</h2>
          <p class="small">Contacts on file (set before this request): <b class="mono">${esc(v.contact_phone) || 'no phone'}</b> · <b class="mono">${esc(v.contact_email) || 'no email'}</b></p>
          ${r.callbacks.map(c => `<div class="note human"><b>${esc(c.outcome)}</b> · ${esc(c.channel)} to ${esc(c.contact_used)}${c.spoke_to ? `, spoke to ${esc(c.spoke_to)}` : ''} · by ${esc(c.logged_by)} · ${esc(when(c.logged_at))}${c.passcode_checked ? ' · passcode correct' : ''}${c.notes ? `<br>${esc(c.notes)}` : ''}</div>`).join('')}
          ${r.links.map(l => `<div class="note human">Confirmation link to <b>${esc(l.sent_to)}</b> · ${l.response ? `<b>${esc(l.response)}</b>${l.responder_name ? ` by ${esc(l.responder_name)}` : ''} ${esc(when(l.responded_at))}` : 'awaiting reply'} · sent by ${esc(l.created_by)}<br><span class="mono small">${esc(base)}/c/${esc(l.token)}</span></div>`).join('')}
          ${['phone', 'email'].filter(ch => (ch === 'phone' ? v.contact_phone : v.contact_email) && !G.contactUsable(v, ch).ok).map(ch => `<div class="flag high">The ${ch === 'phone' ? 'phone number' : 'email'} on file was changed recently. It cannot confirm a bank change until ${esc(when(G.contactUsable(v, ch).until))}.</div>`).join('')}
          ${open ? `<h3>Log a callback</h3><p class="small muted">Hang up on any call the requester started, and call the number on file yourself. Voice and video can be faked.</p><form method="post" action="/requests/${r.id}/callback">
            <div class="row"><div><label>Number / address used</label><select name="channel_contact">${v.contact_phone ? `<option value="phone|${esc(v.contact_phone)}">Phone on file: ${esc(v.contact_phone)}</option><option value="whatsapp|${esc(v.contact_phone)}">WhatsApp to number on file: ${esc(v.contact_phone)}</option>` : ''}${v.contact_email ? `<option value="email|${esc(v.contact_email)}">Email on file: ${esc(v.contact_email)}</option>` : ''}</select></div>
            <div><label>Spoke to</label><input name="spoke_to" placeholder="Name and role"></div></div>
            <div class="row"><div><label>Outcome</label><select name="outcome"><option value="CONFIRMED">Supplier confirmed the change</option><option value="DENIED">Supplier denies requesting it</option><option value="NO_ANSWER">No answer</option></select></div><div><label>Notes</label><input name="notes"></div></div>
            <div class="row"><div><label>Who started the contact?</label><select name="started_by"><option value="">Choose</option><option value="us">We did, using the details on file</option><option value="them">They called or messaged us</option></select></div>
            <div>${v.passcode_hash ? '<label>Supplier passcode they gave on the call</label><input name="passcode" autocomplete="off">' : '<label>Supplier passcode</label><p class="small muted">None set for this supplier.</p>'}</div></div>
            <h3>Challenge questions</h3><p class="small muted">Ask in your own words and in any order. ${['high', 'critical'].includes(r.risk) ? '<b>High-risk: at least 2 must be answered correctly, by phone.</b>' : 'Optional for this risk level. One wrong answer means the call does not count.'}</p>
            ${G.challengeQuestions(v, r).map(q => `<div class="row"><div class="small">${esc(q.question)}<br><span class="muted">Expected: ${esc(q.expected)}</span></div><div><select name="q_${q.code}"><option value="">Not asked</option><option value="correct">Answered correctly</option><option value="wrong">Wrong or avoided</option></select></div></div>`).join('')}
            <p><button>Log callback</button></p></form>
            <p style="display:flex;gap:8px;flex-wrap:wrap"><form method="post" action="/requests/${r.id}/link" class="inline"><button class="secondary">Email confirmation link to ${esc(v.contact_email || 'email on file')}</button></form>
            ${v.contact_phone ? `<a class="btn secondary" target="_blank" rel="noopener" href="https://wa.me/${esc(v.contact_phone.replace(/[^0-9]/g, ''))}?text=${encodeURIComponent(`Hello ${v.contact_name || ''}, this is ${req.ws.name}. We received a request to change your bank account to one ending ${S.mask(r.new_account).slice(-4)}. Did you request this? Please reply YES or NO. (Ref PL-${r.id})`)}">WhatsApp the number on file</a>` : ''}</p>
            <p class="small muted">Only contacts already on file are offered. Numbers or emails in the request itself never count.</p>` : ''}
        </div>
        <div class="card"><h2>${T(req, '3 · Decision')}</h2>
          ${open && S.needsSecondApproval(req.ws.id, r) ? `<div class="need">${inr(S.amountAtStake(r))} is at stake, so your policy needs two approvers. ${r.first_approval_by ? `First approval: ${esc(r.first_approval_by)}, ${esc(when(r.first_approval_at))}. A different approver must now approve.` : 'No approval yet.'}</div>` : ''}
          ${open ? `<form method="post" action="/requests/${r.id}/approve"><label>Approval note</label><input name="reason" placeholder="${r.name_lookup === 'CLOSE_MATCH' ? 'Required: why you accept a close name match' : 'e.g. Confirmed with Ramesh (accounts) on file number'}">
            <label><input type="checkbox" name="no_live_session" value="1" style="width:auto" required> I am not approving this during a call, chat or video meeting the requester started</label>
            <p><button class="ok" ${!r.ready || sodBlock ? 'disabled' : ''}>${T(req, 'Approve change')}</button> ${sodBlock ? `<span class="small muted">${esc(sodBlock)}</span>` : !r.ready ? '<span class="small muted">Complete the steps above first.</span>' : ''}</p></form>
            <form method="post" action="/requests/${r.id}/reject"><label>Reason</label><input name="reason" placeholder="Why rejected">
            <p><button class="secondary" name="fraud" value="0">${T(req, 'Reject')}</button> <button class="danger" name="fraud" value="1">${T(req, 'Block as suspected fraud')}</button></p></form>
            <p class="small muted">Claude cannot approve. The approver must differ from whoever logged the request and whoever confirmed with the supplier.${req.ws.cooling_off_hours ? ` After approval, payments wait ${req.ws.cooling_off_hours}h (your policy).` : ''}</p>`
            : `<p>${V.statusBadge(r.status)} by ${esc(r.decided_by)}</p>`}
        </div>
        <div class="card"><h2>${T(req, 'Notes')}</h2>
          ${r.notes.map(n => `<div class="note ${n.author.startsWith('Claude') ? '' : 'human'}"><span class="small"><b>${esc(n.kind.replace(/_/g, ' '))}</b> · ${esc(n.author)} · ${esc(when(n.created_at))}</span><br>${esc(n.body)}</div>`).join('') || '<p class="muted small">No notes yet. Ask Claude to explain the red flags or draft a verification email.</p>'}
          <form method="post" action="/requests/${r.id}/note"><label>Add a note</label><textarea name="body" style="min-height:60px"></textarea><p><button class="secondary">Save note</button></p></form>
          <p class="small muted">Notes, including Claude's, never change a decision.</p>
        </div>
      </div>
    </div>` });
});

const rid = (req) => req.params.id;
router.post('/requests/:id/edit', act((req) => { S.updateRequest(req.ws.id, rid(req), req.body, req.user); }, 'Saved. Rules re-run.'));
router.post('/requests/:id/lookup', act((req) => { S.recordNameLookup(req.ws.id, rid(req), req.body.result, req.body.name, req.user); }, 'Name look-up recorded.'));
router.post('/requests/:id/callback', act((req) => {
  const [channel, contact] = String(req.body.channel_contact || '').split('|');
  S.logCallback(req.ws.id, rid(req), { channel, contact_used: contact, spoke_to: req.body.spoke_to, outcome: req.body.outcome, notes: req.body.notes, started_by: req.body.started_by, passcode: req.body.passcode,
    answers: Object.fromEntries(Object.entries(req.body).filter(([k]) => k.startsWith('q_')).map(([k, x]) => [k.slice(2), x])) }, req.user);
}, 'Callback logged.'));
router.post('/requests/:id/link', async (req, res) => {
  try {
    const l = S.createConfirmLink(req.ws.id, rid(req), req.user);
    const r = S.getRequest(req.ws.id, rid(req));
    const base = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || `${req.protocol}://${req.get('host')}`;
    const m = await I.sendEmail(req.ws.id, 'supplier_confirmation', l.sent_to, `${req.ws.name}: please confirm a bank-detail change`,
      `Hello ${r.vendor.contact_name || ''},\n\n${req.ws.name} received a request to pay ${r.vendor.legal_name} into a new bank account ending ${S.mask(r.new_account).slice(-4)}.\nPlease confirm whether you made this request:\n${base}/c/${l.token}\n\nIf you did not, someone may be impersonating you. Choosing "No" blocks the payment.\n\n${req.ws.name}`);
    res.redirect(`/requests/${rid(req)}?ok=${encodeURIComponent(m.sent ? `Confirmation email sent to ${l.sent_to}.` : `Link created. Email sending is off, so copy the message from Outbox and send it to ${l.sent_to} only.`)}`);
  } catch (e) { res.redirect(`/requests/${rid(req)}?err=${encodeURIComponent(e.message)}`); }
});
router.post('/requests/:id/namecheck', async (req, res) => {
  try {
    const r = S.getRequest(req.ws.id, rid(req));
    if (r.status !== 'HOLD') throw new S.RuleError('Request is closed.');
    if (process.env.CASHFREE_CLIENT_ID && (r.new_bank_country || r.vendor.country) !== 'IN') throw new S.RuleError('The automated check covers Indian accounts only. Use the cross-border check.');
    const x = await I.runNameCheck(req.ws.id, r, r.vendor, req.user.email, 'user');
    res.redirect(`/requests/${rid(req)}?ok=${encodeURIComponent(`Name check: ${x.result}${x.name_at_bank ? ` ("${x.name_at_bank}")` : ''}${x.simulated ? ' (demo: simulated bank response)' : ''}.`)}`);
  } catch (e) { res.redirect(`/requests/${rid(req)}?err=${encodeURIComponent(e.message)}`); }
});
router.post('/requests/:id/approve', act((req) => { return { r: S.approve(req.ws.id, rid(req), req.user, req.body.reason, { no_live_session: req.body.no_live_session === '1' }) }; }, (x) => x.r.status === 'APPROVED' ? 'Approved. The new account is now on file.' : 'First approval recorded. A second approver must also approve.'));
router.post('/requests/:id/reject', act((req) => { S.reject(req.ws.id, rid(req), req.user, req.body.reason, req.body.fraud === '1'); }, 'Decision recorded.'));
router.post('/requests/:id/note', act((req) => { S.addNote(req.ws.id, { request_id: Number(rid(req)), kind: 'comment', body: req.body.body }, req.user.email, 'user'); }, 'Note saved.'));

// ---------- evidence pack ----------
router.get('/requests/:id/evidence', (req, res) => {
  let r;
  try { r = S.getRequest(req.ws.id, req.params.id); } catch { return res.status(404).send('Not found'); }
  const trail = all("SELECT * FROM audit WHERE workspace_id = ? AND entity = 'change_request' AND entity_id = ? ORDER BY id", req.ws.id, r.id);
  const confirmed = r.callbacks.find(c => c.outcome === 'CONFIRMED' || c.outcome === 'DENIED') || r.links.find(l => l.response === 'CONFIRMED' || l.response === 'DENIED');
  audit(req.ws.id, req.user.email, 'user', 'evidence.viewed', 'change_request', r.id, {});
  page(req, res, { title: `Evidence #${r.id}`, active: 'requests', body: `<div class="card">
    <div class="sp"><div><h1>Evidence pack · bank-detail change #${r.id}</h1><p class="sub">${esc(req.ws.name)} · generated ${esc(when(now()))} by ${esc(req.user.email)} · policy version ${req.ws.policy_version}</p></div>
    <button class="noprint" onclick="window.print()">Print / save as PDF</button></div>
    <h2>Summary</h2><table>
      <tr><th>Supplier</th><td>${esc(r.vendor.legal_name)} (${esc(r.vendor.country)}${r.vendor.gstin ? `, GSTIN ${esc(r.vendor.gstin)}` : ''})</td></tr>
      <tr><th>Requested account</th><td class="mono">${esc(r.new_account)} · ${esc(r.new_routing)} · ${esc(r.new_bank_country)} · "${esc(r.new_account_name)}"</td></tr>
      <tr><th>Outcome</th><td>${V.statusBadge(r.status)} ${r.decided_by ? `by ${esc(r.decided_by)} on ${esc(when(r.decided_at))}` : 'pending'}${r.decision_reason ? ` — ${esc(r.decision_reason)}` : ''}</td></tr>
      <tr><th>Logged</th><td>${esc(when(r.created_at))} by ${esc(r.requested_by)} (${esc(r.source)})</td></tr>
      <tr><th>Original message hash</th><td class="mono small">${esc(r.raw_email_sha256 || 'no message stored')}</td></tr></table>
    <h2 style="margin-top:18px">Rule results</h2>${r.flags.map(f => `<div class="flag ${esc(f.severity)}"><code>${esc(f.code)}</code> · ${esc(f.message)}</div>`).join('') || '<p>No flags.</p>'}
    <h2 style="margin-top:18px">Controls performed</h2><table>
      <tr><th>Out-of-band confirmation to contact on file</th><td>${confirmed ? 'Yes' : 'No'}</td></tr>
      ${r.callbacks.map(c => `<tr><th>Callback</th><td>${esc(c.channel)} to ${esc(c.contact_used)} (on file) · ${esc(c.outcome)} · spoke to ${esc(c.spoke_to || '—')} · by ${esc(c.logged_by)} · ${esc(when(c.logged_at))}<br><span class="small">Contact started by: ${c.started_by === 'us' ? 'our team' : c.started_by === 'them' ? 'the other side' : 'not recorded'} · Passcode: ${c.passcode_checked ? 'correct' : c.outcome === 'PASSCODE_FAILED' ? 'WRONG' : 'not used'}${JSON.parse(c.challenges || '[]').filter(q => q.result !== 'not_asked').map(q => `<br>Q: ${esc(q.question)} ${esc(q.result)}`).join('')}</span></td></tr>`).join('')}
      ${r.links.map(l => `<tr><th>Supplier link</th><td>sent to ${esc(l.sent_to)} (on file) by ${esc(l.created_by)} · ${esc(l.response || 'no reply')} ${esc(when(l.responded_at))}</td></tr>`).join('')}
      <tr><th>Bank name look-up</th><td>${esc(r.name_lookup)} ${r.name_lookup_name ? `("${esc(r.name_lookup_name)}")` : ''} ${r.name_lookup_by ? `by ${esc(r.name_lookup_by)}` : ''}${r.name_check_reference ? ` · cross-border check ${esc(r.name_check_code)}, ${esc(r.name_check_reference)}` : ''}</td></tr>
      ${r.first_approval_by ? `<tr><th>First approval (large amount)</th><td>${esc(r.first_approval_by)} on ${esc(when(r.first_approval_at))}</td></tr>` : ''}
      <tr><th>Not approved during a live call or meeting</th><td>${r.status === 'APPROVED' ? (r.live_session_ruled_out ? 'Confirmed by the approver' : 'Not recorded') : 'Not applicable'}</td></tr>
      <tr><th>Segregation of duties</th><td>Logged by ${esc(r.requested_by)}; confirmed by ${esc([...new Set([...r.callbacks.map(c => c.logged_by), ...r.links.map(l => l.created_by)])].join(', ') || '—')}; decided by ${esc(r.decided_by || '—')}</td></tr>
      <tr><th>Cooling-off / first-payment cap</th><td>${req.ws.cooling_off_hours}h / ${req.ws.first_payment_cap ? inr(req.ws.first_payment_cap) : 'none'} (customer policy)</td></tr></table>
    <h2 style="margin-top:18px">Full timeline</h2><table><tr><th>When</th><th>Who</th><th>What</th><th>Detail</th></tr>
      ${trail.map(a => `<tr><td class="small" style="white-space:nowrap">${esc(when(a.at))}</td><td class="small">${esc(a.actor)}</td><td>${esc(a.action)}</td><td class="small mono">${esc(a.detail || '')}</td></tr>`).join('')}</table>
    ${r.raw_email ? `<h2 style="margin-top:18px">Original message (untrusted)</h2><pre class="email">${esc(r.raw_email)}</pre>` : ''}
    <h2 style="margin-top:18px">Notes for auditors and insurers</h2>
    <p class="small">For statutory auditors: CARO 2020 clause 3(xi)(a) asks whether any fraud by or on the company was noticed during the year; this record documents the attempt and the controls applied. Under section 143(12) of the Companies Act, 2013, frauds of ₹1 crore or more are reported by the auditor to the Central Government (Form ADT-4); smaller ones go to the audit committee or board.${(r.amount_mentioned || 0) >= 10000000 ? ' <b>The amount mentioned in this request is ₹1 crore or more.</b>' : ''} For insurers: many social-engineering endorsements require callback verification using contact details already on file and dual authorisation; this pack shows which of those were performed and by whom. PayeeLock records controls performed; it does not guarantee a payee's identity.</p>
  </div>` });
});

// ---------- vendors ----------
router.get('/vendors', (req, res) => {
  const q = req.query.q || '';
  const rows = S.listVendors(req.ws.id, q);
  page(req, res, { title: 'Suppliers', active: 'vendors', body: `<div class="sp"><div><h1>Suppliers</h1><p class="sub">The vendor master. Bank details change only through a held, confirmed, approved request.</p></div><div><a class="btn secondary" href="/vendors/import">Import CSV (Tally / Zoho)</a> <a class="btn" href="/vendors/new">Add supplier</a></div></div>
    <form><input name="q" value="${esc(q)}" placeholder="Search by name or GSTIN"></form><div class="card" style="margin-top:12px"><table><tr><th>Supplier</th><th>Country</th><th>GSTIN</th><th>Account on file</th><th>Bank status</th><th>Contacts on file</th></tr>
    ${rows.map(v => `<tr><td><a href="/vendors/${v.id}">${esc(v.legal_name)}</a></td><td>${esc(v.country)}</td><td class="mono small">${esc(v.gstin)} ${v.gstin ? (R.gstinValid(v.gstin) ? '' : V.badge('invalid', 'block')) : ''}</td><td class="mono">${esc(S.mask(v.bank_account))}</td><td>${V.statusBadge(v.release_at && new Date(v.release_at) > new Date() ? 'COOLING_OFF' : v.bank_status)}</td><td class="small">${esc(v.contact_phone)}<br>${esc(v.contact_email)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No suppliers.</td></tr>'}</table></div>` });
});

function vendorForm(v, isApprover) {
  const ro = () => '';
  return `<div class="row"><div><label>Legal name</label><input name="legal_name" required value="${esc(v?.legal_name)}"></div><div><label>Trade name</label><input name="trade_name" value="${esc(v?.trade_name)}"></div></div>
  <div class="row3"><div><label>Country (ISO)</label><input name="country" value="${esc(v?.country || 'IN')}"></div><div><label>GSTIN</label><input name="gstin" value="${esc(v?.gstin)}"></div><div><label>PAN</label><input name="pan" value="${esc(v?.pan)}"></div></div>
  ${v ? `<label>GST portal status (as checked on gst.gov.in)</label><select name="gst_status">${['UNCHECKED', 'ACTIVE', 'CANCELLED', 'SUSPENDED'].map(s => `<option ${v.gst_status === s ? 'selected' : ''}>${s}</option>`).join('')}</select>` : ''}
  <div class="row"><div><label>Udyam registration (MSME)</label><input name="udyam" value="${esc(v?.udyam)}" placeholder="UDYAM-MH-26-0012345"></div><div><label>MSME category</label><select name="msme_category">${['', 'MICRO', 'SMALL', 'MEDIUM'].map(c => `<option ${(v?.msme_category || '') === c ? 'selected' : ''}>${c}</option>`).join('')}</select></div></div>
  <div class="row"><div><label>ABN (Australian suppliers)</label><input name="abn" value="${esc(v?.abn)}"></div><div><label>E-invoice ID (Peppol / InvoiceNow / MyInvois)</label><input name="einvoice_id" value="${esc(v?.einvoice_id)}"></div></div>
  <label>Company email domains (comma-separated)</label><input name="email_domains" value="${esc(v?.email_domains)}" ${ro('email_domains')}>
  <div class="row3"><div><label>Contact name</label><input name="contact_name" value="${esc(v?.contact_name)}"></div><div><label>Contact email on file</label><input name="contact_email" value="${esc(v?.contact_email)}" ${ro('contact_email')}></div><div><label>Contact phone on file</label><input name="contact_phone" value="${esc(v?.contact_phone)}" ${ro('contact_phone')}></div></div>
  <label>Company formed on (if known)</label><input name="incorporated_on" type="date" value="${esc(v?.incorporated_on)}">`;
}

router.get('/vendors/new', (req, res) => page(req, res, { title: 'Add supplier', active: 'vendors', body: `<h1>Add supplier</h1><p class="sub">Use details from a trusted source such as the signed contract. Bank details start on HOLD.</p>
  <div class="card"><form method="post" action="/vendors">${vendorForm(null, true)}<h3>Bank details (optional)</h3>
  <div class="row"><div><label>Account number / IBAN</label><input name="bank_account"></div><div><label>IFSC / SWIFT</label><input name="bank_routing"></div></div>
  <div class="row3"><div><label>Bank country</label><input name="bank_country"></div><div><label>Account holder name</label><input name="bank_account_name"></div><div><label>Bank name</label><input name="bank_name"></div></div><p><button>Add supplier</button></p></form></div>` }));

router.post('/vendors', act((req) => { const { vendor } = S.registerVendor(req.ws.id, req.body, req.user.email, 'user'); return `/vendors/${vendor.id}`; }, 'Supplier added.'));

router.get('/vendors/:id', (req, res) => {
  const v = S.vendorById(req.ws.id, req.params.id);
  if (!v) return res.status(404).send('Not found');
  const reqs = all('SELECT * FROM change_requests WHERE vendor_id = ? ORDER BY id DESC', v.id);
  const inv = all('SELECT * FROM invoices WHERE vendor_id = ? ORDER BY due_date', v.id);
  const notes = all('SELECT * FROM notes WHERE vendor_id = ? ORDER BY id DESC', v.id);
  const isApprover = S.APPROVER_ROLES.has(req.user.role);
  const cooling = v.release_at && new Date(v.release_at) > new Date();
  const pendingCC = all("SELECT * FROM contact_changes WHERE vendor_id = ? AND status = 'PENDING' ORDER BY id", v.id);
  const tax = C.treatyStatus(req.ws.id, v);
  const checks = [];
  if (v.pan) checks.push(R.panValid(v.pan) ? V.badge('PAN format ok', 'allow') : V.badge('PAN format invalid', 'block'));
  if (v.pan && v.gstin) checks.push(R.panMatchesGstin(v.pan, v.gstin) ? V.badge('PAN matches GSTIN', 'allow') : V.badge('PAN ≠ GSTIN', 'block'));
  if (v.udyam) checks.push(R.udyamValid(v.udyam) ? V.badge(`Udyam ok${v.msme_category ? ' · ' + v.msme_category : ''}`, 'allow') : V.badge('Udyam format invalid', 'block'));
  if (v.country === 'AU') checks.push(R.abnValid(v.abn) ? V.badge('ABN valid', 'allow') : V.badge('No valid ABN: 47% withholding', 'block'));
  if (tax.applies) checks.push(tax.ok ? V.badge('tax papers valid', 'allow') : V.badge('tax papers missing/expired', 'block'));
  page(req, res, { title: v.legal_name, active: 'vendors', body: `<h1>${esc(v.legal_name)}</h1><p class="sub">${V.statusBadge(cooling ? 'COOLING_OFF' : v.bank_status)} ${v.gstin ? `GSTIN <span class="mono">${esc(v.gstin)}</span> ${R.gstinValid(v.gstin) ? V.badge('checksum ok', 'allow') : V.badge('checksum fails', 'block')} · GST status ${esc(v.gst_status)}${v.gst_legal_name ? ` · GST legal name "${esc(v.gst_legal_name)}"` : ''}${v.gst_checked_by ? ` <span class="small">(checked ${esc(when(v.gst_checked_at))} by ${esc(v.gst_checked_by)})</span>` : ''}` : ''} ${checks.join(' ')}</p>
    ${v.gstin ? `<form method="post" action="/vendors/${v.id}/gst" class="noprint" style="margin:-10px 0 16px"><button class="secondary">Check GSTIN on GST public search${process.env.GST_API_URL ? '' : ' (demo)'}</button> ${tax.applies ? `<a href="/tax">Tax papers →</a>` : ''} <a href="/invoices">Invoices →</a></form>` : ''}
    <div class="grid g2"><div>
      <div class="card"><h2>Verified bank account</h2>${v.bank_account ? `<table><tr><th>Account</th><td class="mono">${esc(v.bank_account)}</td></tr><tr><th>Bank code</th><td class="mono">${esc(v.bank_routing)}</td></tr><tr><th>Country</th><td>${esc(v.bank_country)}</td></tr><tr><th>Name</th><td>${esc(v.bank_account_name)}</td></tr><tr><th>Verified</th><td>${esc(when(v.bank_verified_at))}${cooling ? ` · cooling-off until ${esc(when(v.release_at))}<form method="post" action="/vendors/${v.id}/release" style="margin-top:6px"><input name="reason" placeholder="Reason to end cooling-off early (logged)" required><button class="secondary" style="margin-top:4px">End cooling-off early</button></form>` : ''}</td></tr><tr><th>First payment</th><td>${v.first_payment_done ? 'Receipt confirmed by supplier' : `Not yet confirmed <form method="post" action="/vendors/${v.id}/first-payment" class="inline"><button class="secondary" style="padding:2px 8px">Supplier confirmed receipt</button></form>`}</td></tr></table>` : '<p class="muted">No verified account yet.</p>'}
        <details><summary>Propose a bank change</summary><form method="post" action="/vendors/${v.id}/change">
          <div class="row"><div><label>New account</label><input name="new_account" required></div><div><label>IFSC / SWIFT</label><input name="new_routing"></div></div>
          <div class="row3"><div><label>Bank country</label><input name="new_bank_country" value="${esc(v.country)}"></div><div><label>Account name</label><input name="new_account_name"></div><div><label>Sender email</label><input name="sender_email"></div></div>
          <label>Reason given</label><input name="claimed_reason"><label>Message text</label><textarea name="raw_email"></textarea><p><button>Log request (goes on HOLD)</button></p></form></details></div>
      <div class="card"><h2>Bank-change history</h2><table>${reqs.map(r => `<tr><td><a href="/requests/${r.id}">#${r.id}</a></td><td class="mono">${esc(S.mask(r.new_account))}</td><td>${V.statusBadge(r.status)}</td><td>${V.riskBadge(r.risk)}</td><td class="small">${esc(when(r.created_at))}</td></tr>`).join('') || '<tr><td class="muted">None.</td></tr>'}</table></div>
      <div class="card"><h2>Invoices</h2><table>${inv.map(i => `<tr><td>${esc(i.number)}</td><td>${inr(i.amount)}</td><td>${esc(i.due_date)}</td><td>${esc(i.status)}</td><td class="small">${C.invoiceFlags(i, v, req.ws.country || 'IN').map(f => `<span class="pill">${esc(f.code)}</span>`).join(' ')}</td></tr>`).join('') || '<tr><td class="muted">None.</td></tr>'}</table></div>
    </div><div>
      ${pendingCC.map(c => `<div class="card" style="border-color:#e6c07a"><h2>Contact change waiting for a second person</h2><table>${Object.entries(JSON.parse(c.changes)).map(([f, ch]) => `<tr><th>${esc(f)}</th><td class="mono">${esc(ch.from)}</td><td>→</td><td class="mono">${esc(ch.to)}</td></tr>`).join('')}</table>
        <p class="small muted">Proposed by ${esc(c.proposed_by)} · ${esc(when(c.proposed_at))}</p>
        ${(() => { const rd = G.contactReadiness(c, v); return `${rd.checks.map(x => `<div class="note human">${esc(x.channel.replace('_', ' '))} · ${esc(x.contact_used)} · <b>${esc(x.outcome.replace('_', ' '))}</b> · by ${esc(x.logged_by)}</div>`).join('')}${rd.missing.map(m => `<div class="need">${esc(m)}</div>`).join('') || '<div class="msg ok">Confirmed through two channels. A different person can approve.</div>'}`; })()}
        <form method="post" action="/contact-changes/${c.id}/check"><div class="row3"><div><label>Confirmed through</label><select name="channel">${v.contact_phone ? `<option value="phone">Old phone: ${esc(v.contact_phone)}</option>` : ''}${v.contact_email ? `<option value="email">Old email: ${esc(v.contact_email)}</option>` : ''}<option value="in_person">In person</option><option value="signed_document">Signed document</option></select></div>
        <div><label>Result</label><select name="outcome"><option value="CONFIRMED">Supplier confirmed</option><option value="DENIED">Supplier denies it</option><option value="NO_ANSWER">No answer</option></select></div><div><label>Who started the contact?</label><select name="started_by"><option value="">Choose</option><option value="us">We did</option><option value="them">They did</option></select></div></div>
        <div class="row"><div><label>Spoke to</label><input name="spoke_to"></div><div>${v.passcode_hash ? '<label>Supplier passcode (phone)</label><input name="passcode" autocomplete="off">' : ''}</div></div><p><button class="secondary">Record check</button></p></form>
        <form method="post" action="/contact-changes/${c.id}"><button class="ok" name="decision" value="approve" ${c.proposed_by === req.user.email || !isApprover ? 'disabled' : ''}>Approve</button> <button class="secondary" name="decision" value="reject" ${!isApprover ? 'disabled' : ''}>Reject</button>
        ${c.proposed_by === req.user.email ? '<span class="small muted">You proposed this; someone else must approve.</span>' : ''}</form></div>`).join('')}
      <div class="card"><h2>Edit supplier</h2><form method="post" action="/vendors/${v.id}">${vendorForm(v, isApprover)}<p><button>Save</button></p></form>
      <p class="small muted">Callbacks use the contact details on file, so changing them needs the supplier's confirmation through an old contact and a second channel, then a second person's approval. New details wait ${req.ws.contact_cooling_hours} hours before they can confirm a bank change.</p></div>
      <div class="card"><h2>Supplier passcode</h2><p class="small">${v.passcode_hash ? `Set on ${esc(when(v.passcode_set_at))} by ${esc(v.passcode_set_by)}. It cannot be shown again.` : 'Not set.'} The supplier says it on a callback, so a cloned voice alone is not enough. Agree it in person or by phone, never by email.</p>
      ${isApprover ? `<form method="post" action="/vendors/${v.id}/passcode"><input name="passcode" minlength="8" required autocomplete="off" placeholder="At least 8 characters"><p><button class="secondary">${v.passcode_hash ? 'Replace' : 'Set'} passcode</button></p></form>` : ''}</div>
      ${notes.length ? `<div class="card"><h2>Notes</h2>${notes.map(n => `<div class="note"><span class="small"><b>${esc(n.kind)}</b> · ${esc(n.author)}</span><br>${esc(n.body)}</div>`).join('')}</div>` : ''}
    </div></div>` });
});

router.post('/vendors/:id', act((req) => S.updateVendor(req.ws.id, req.params.id, req.body, req.user), (r) => r.pendingContact ? 'Saved. The contact-detail change needs a second person to approve before it takes effect.' : 'Supplier saved.'));
router.post('/contact-changes/:id', act((req) => { S.decideContactChange(req.ws.id, req.params.id, req.user, req.body.decision === 'approve'); }, 'Decision recorded.'));
router.post('/vendors/:id/change', act((req) => { const r = S.createChangeRequest(req.ws.id, req.params.id, req.body, req.user.email, 'user', 'web'); return `/requests/${r.id}`; }, 'Logged and placed on HOLD.'));
router.post('/vendors/:id/release', act((req) => { S.earlyRelease(req.ws.id, req.params.id, req.user, req.body.reason); }, 'Cooling-off ended early. Reason logged.'));
router.post('/vendors/:id/gst', async (req, res) => {
  const v = S.vendorById(req.ws.id, req.params.id);
  try {
    if (!v || !v.gstin) throw new S.RuleError('No GSTIN on file');
    const g = await I.gstLookup(v.gstin, v.legal_name);
    run('UPDATE vendors SET gst_status = ?, gst_legal_name = ?, gst_checked_at = ?, gst_checked_by = ? WHERE id = ?', g.status, g.legal_name || null, now(), `${req.user.email}${g.simulated ? ' (demo)' : ''}`, v.id);
    audit(req.ws.id, req.user.email, 'user', 'vendor.gst_checked', 'vendor', v.id, g);
    for (const r of all("SELECT id FROM change_requests WHERE vendor_id = ? AND status = 'HOLD'", v.id)) S.updateRequest(req.ws.id, r.id, {}, req.user);
    res.redirect(`/vendors/${v.id}?ok=${encodeURIComponent(`GST status ${g.status}${g.legal_name ? `, legal name "${g.legal_name}"` : ''}${g.simulated ? ' (demo: simulated response)' : ''}.`)}`);
  } catch (e) { res.redirect(`/vendors/${req.params.id}?err=${encodeURIComponent(e.message)}`); }
});
router.post('/vendors/:id/first-payment', act((req) => { S.markFirstPayment(req.ws.id, req.params.id, req.user); }, 'First-payment cap lifted.'));

// ---------- payment gate ----------
router.get('/gate', (req, res) => {
  const vendors = S.listVendors(req.ws.id);
  const checks = all('SELECT g.*, v.legal_name FROM gate_checks g LEFT JOIN vendors v ON v.id = g.vendor_id WHERE g.workspace_id = ? ORDER BY g.id DESC LIMIT 15', req.ws.id);
  let result = '';
  if (req.query.vendor) {
    const r = S.gateCheck(req.ws.id, { vendor: req.query.vendor, account: req.query.account, amount: req.query.amount }, req.user.email, 'user');
    result = `<div class="card"><div class="gate">${V.decisionBadge(r.decision)}</div>${r.reasons.map(x => `<div class="flag ${r.decision === 'BLOCK' ? 'high' : r.decision === 'HOLD' ? 'medium' : 'info'}"><code>${esc(x.code)}</code><br>${esc(x.message)}</div>`).join('')}</div>`;
  }
  page(req, res, { title: 'Payment gate', active: 'gate', body: `<h1>Payment gate</h1><p class="sub">Any person or AI agent asks here before paying a supplier. Claude uses the same check through <span class="mono">check_payee_before_payment</span>.</p>
    <div class="grid g2"><div><div class="card"><form><label>Supplier</label><select name="vendor">${vendors.map(v => `<option value="${v.id}" ${String(req.query.vendor) === String(v.id) ? 'selected' : ''}>${esc(v.legal_name)}</option>`).join('')}</select>
    <div class="row"><div><label>Account to pay (blank = account on file)</label><input name="account" value="${esc(req.query.account)}"></div><div><label>Amount (₹)</label><input name="amount" value="${esc(req.query.amount)}"></div></div><p><button>Check</button></p></form></div>${result}</div>
    <div class="card"><h2>Recent checks</h2><table><tr><th>When</th><th>Supplier</th><th>Amount</th><th>Decision</th><th>By</th></tr>${checks.map(c => `<tr><td class="small">${esc(when(c.at))}</td><td>${esc(c.legal_name || '?')}</td><td>${inr(c.amount)}</td><td>${V.decisionBadge(c.decision)}</td><td class="small">${esc(c.caller)}</td></tr>`).join('')}</table></div></div>` });
});

// ---------- payment file screening ----------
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

const SAMPLE_CSV = `vendor,account,ifsc,amount,reference
Acme Steel Industries Pvt Ltd,50200012345678,HDFC0001234,480000,INV-AS-2291
Shenzhen Precision Sensors Co Ltd,,,325000,INV-SZ-0912
Gupta Logistics,912010045678123,UTIB0000456,62000,INV-GL-118
Gupta Logistics,31234567890123,SBIN0001111,18000,INV-GL-119
Acme Steel Industries Pvt Ltd,7700112233445566,ICIC0009999,150000,INV-AS-2292`;

router.get('/screen', (req, res) => page(req, res, { title: 'Payment file', active: 'screen', body: `<h1>Screen a payment file</h1><p class="sub">Paste or load the bulk-payment CSV before uploading it to your bank. Every row is checked against verified accounts.</p>
  <div class="card"><form method="post" action="/screen"><label>CSV file</label><input type="file" accept=".csv,text/csv" onchange="const f=this.files[0];if(f){f.text().then(t=>document.getElementById('csv').value=t)}">
  <label>CSV text (columns: vendor, account, ifsc, amount, reference)</label><textarea id="csv" name="csv" style="min-height:160px" class="mono">${esc(SAMPLE_CSV)}</textarea><p><button>Screen file</button></p></form></div>` }));

router.post('/screen', (req, res) => {
  const rows = parseCsv(String(req.body.csv || ''));
  if (!rows.length) return res.redirect('/screen?err=' + encodeURIComponent('Empty file'));
  const header = rows[0].map(h => h.trim().toLowerCase());
  const idx = (names) => header.findIndex(h => names.includes(h));
  const iv = idx(['vendor', 'supplier', 'beneficiary', 'name']), ia = idx(['account', 'account number', 'account_no']), ir = idx(['ifsc', 'swift', 'routing']), im = idx(['amount']), iref = idx(['reference', 'ref', 'invoice']);
  if (iv < 0) return res.redirect('/screen?err=' + encodeURIComponent('Need a "vendor" column'));
  const data = rows.slice(1).slice(0, 1000).map(r => ({ vendor: r[iv], account: ia >= 0 ? r[ia] : '', routing: ir >= 0 ? r[ir] : '', amount: im >= 0 ? Number(String(r[im]).replace(/[^0-9.]/g, '')) : 0, reference: iref >= 0 ? r[iref] : '' }));
  const out = S.screenRows(req.ws.id, data, req.user.email, 'user');
  audit(req.ws.id, req.user.email, 'user', 'file.screened', null, null, { rows: out.length, blocked: out.filter(o => o.decision === 'BLOCK').length, held: out.filter(o => o.decision === 'HOLD').length });
  const toCsv = (list) => ['vendor,account,ifsc,amount,reference,decision,reasons', ...list.map(o => [o.vendor, o.account, o.routing, o.amount, o.reference, o.decision, o.reasons.map(r => r.code).join(' ')].map(x => `"${String(x ?? '').replace(/"/g, '""')}"`).join(','))].join('\n');
  const dl = (name, content) => `<a class="btn secondary" download="${name}" href="data:text/csv;charset=utf-8,${encodeURIComponent(content)}">${name}</a>`;
  const allowed = out.filter(o => o.decision === 'ALLOW'), held = out.filter(o => o.decision !== 'ALLOW');
  page(req, res, { title: 'Screening result', active: 'screen', body: `<h1>Screening result</h1><p class="sub">${allowed.length} ALLOW · ${out.filter(o => o.decision === 'HOLD').length} HOLD · ${out.filter(o => o.decision === 'BLOCK').length} BLOCK</p>
    <div class="card"><table><tr><th>Row</th><th>Supplier</th><th>Account</th><th>Amount</th><th>Ref</th><th>Decision</th><th>Why</th></tr>${out.map(o => `<tr><td>${o.row}</td><td>${esc(o.vendor)}</td><td class="mono">${esc(S.mask(o.account)) || '<span class="muted">on file</span>'}</td><td>${inr(o.amount)}</td><td>${esc(o.reference)}</td><td>${V.decisionBadge(o.decision)}</td><td class="small">${o.reasons.map(r => esc(r.message)).join('<br>')}</td></tr>`).join('')}</table>
    <p>${dl('clean-to-upload.csv', toCsv(allowed))} ${dl('held-and-blocked.csv', toCsv(held))} <a href="/screen">Screen another file</a></p></div>` });
});

// ---------- digest, activity ----------
router.get('/digest', (req, res) => {
  const d = S.pendingRisks(req.ws.id, 7);
  page(req, res, { title: 'Weekly digest', active: 'digest', body: `<h1>Weekly digest</h1><p class="sub">Generated from records by fixed rules. Ask Claude to turn it into a CFO note with <span class="mono">list_pending_risks</span>.</p>
    <div class="grid g3"><div class="card"><div class="kpi">${d.held_changes.length}<small>changes on hold</small></div></div><div class="card"><div class="kpi">${d.blocked_last_7_days}<small>blocked as fraud (7 days)</small></div></div><div class="card"><div class="kpi">${d.contact_detail_changes_last_7_days}<small>contact-on-file changes (7 days)</small></div></div></div>
    <div class="card"><h2>North-star metric</h2><p>Approved bank changes in the last 7 days with a logged out-of-band supplier confirmation: <b>${d.north_star.approved_with_logged_out_of_band_confirmation} of ${d.north_star.approved_last_7_days}</b>.</p></div>
    <div class="card"><h2>Held changes</h2><table><tr><th>#</th><th>Supplier</th><th>Risk</th><th>Age</th><th>Waiting for</th></tr>${d.held_changes.map(h => `<tr><td><a href="/requests/${h.id}">#${h.id}</a></td><td>${esc(h.supplier)}</td><td>${V.riskBadge(h.risk)}</td><td>${h.age_hours}h</td><td class="small">${esc(h.waiting_for.join(', '))}</td></tr>`).join('')}</table></div>
    <div class="card"><h2>Payments due in 7 days the gate would stop</h2><table>${d.payments_at_risk.map(p => `<tr><td>${esc(p.invoice)}</td><td>${esc(p.supplier)}</td><td>${inr(p.amount)}</td><td>${esc(p.due_date)}</td><td>${V.decisionBadge(p.gate)}</td></tr>`).join('') || '<tr><td class="muted">None.</td></tr>'}</table></div>` });
});

router.get('/activity', (req, res) => {
  const rows = all('SELECT * FROM audit WHERE workspace_id = ? ORDER BY id DESC LIMIT 300', req.ws.id);
  page(req, res, { title: 'Audit log', active: 'activity', body: `<h1>Audit log</h1><p class="sub">Every action by people, Claude and suppliers. Append-only.</p><div class="card"><table><tr><th>When</th><th>Who</th><th>Type</th><th>Action</th><th>Item</th><th>Detail</th></tr>
    ${rows.map(a => `<tr><td class="small">${esc(when(a.at))}</td><td class="small">${esc(a.actor)}</td><td>${a.actor_type === 'claude' ? V.badge('Claude', 'claude') : V.badge(a.actor_type, 'muted')}</td><td>${esc(a.action)}</td><td>${a.entity === 'change_request' ? `<a href="/requests/${a.entity_id}">#${a.entity_id}</a>` : a.entity === 'vendor' && a.entity_id ? `<a href="/vendors/${a.entity_id}">supplier ${a.entity_id}</a>` : ''}</td><td class="small mono" style="max-width:380px;word-break:break-word">${esc(a.detail || '')}</td></tr>`).join('')}</table></div>` });
});

// ---------- settings ----------
router.get('/settings', (req, res) => {
  const w = req.ws; const can = ['admin', 'approver', 'ca'].includes(req.user.role);
  page(req, res, { title: 'Policy', active: 'settings', body: `<h1>Your payment-safety policy</h1><p class="sub">These numbers are your company's own policy. PayeeLock found no industry standard for them, so you set them. Policy version ${w.policy_version}.</p>
    <div class="card"><form method="post" action="/settings">
    <div class="row"><div><label>Cooling-off after a bank change is approved (hours)</label><input name="cooling_off_hours" type="number" min="0" value="${w.cooling_off_hours}" ${can ? '' : 'disabled'}></div>
    <div><label>First payment to a new account capped at (₹, 0 = no cap)</label><input name="first_payment_cap" type="number" min="0" value="${w.first_payment_cap}" ${can ? '' : 'disabled'}></div></div>
    <div class="row"><div><label>Flag changes near open invoices of at least (₹, 0 = off)</label><input name="large_invoice_threshold" type="number" min="0" value="${w.large_invoice_threshold}" ${can ? '' : 'disabled'}></div>
    <div><label>…due within (days)</label><input name="invoice_window_days" type="number" min="1" value="${w.invoice_window_days}" ${can ? '' : 'disabled'}></div></div>
    <label><input type="checkbox" name="require_name_lookup" value="1" style="width:auto" ${w.require_name_lookup ? 'checked' : ''} ${can ? '' : 'disabled'}> Require a recorded bank name look-up for Indian accounts</label>
    <label><input type="checkbox" name="network_opt_in" value="1" style="width:auto" ${w.network_opt_in ? 'checked' : ''} ${can ? '' : 'disabled'}> Join the PayeeLock network: share one-way hashes of accounts you block and of supplier-confirmed accounts, and see others' signals. No names or numbers leave your workspace.</label>
    <label><input type="checkbox" name="treaty_module" value="1" style="width:auto" ${w.treaty_module ? 'checked' : ''} ${can ? '' : 'disabled'}> Tax-residency papers module: hold payments to foreign suppliers when required papers are missing or expired</label>
    <div class="row"><div><label>Your company's country (payer country for tax rules)</label><select name="country" ${can ? '' : 'disabled'}>${['IN', 'SG', 'ID', 'PH', 'AU'].map(c => `<option ${w.country === c ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
    <div><label>Delete stored email text this many days after a request closes (0 = keep; DPDP data minimisation)</label><input name="retention_days" type="number" min="0" value="${w.retention_days}" ${can ? '' : 'disabled'}></div></div>
    <h3>Safeguards</h3>
    <label>Need two approvers when the supplier's open invoices or the amount mentioned reach (₹, 0 = off)</label><input name="second_approval_over" type="number" min="0" value="${w.second_approval_over}" ${can ? '' : 'disabled'}>
    <label>Ask a bank abroad for a missing answer every (hours, 0 = off)</label><input name="chase_hours" type="number" min="0" value="${w.chase_hours}" ${can ? '' : 'disabled'}>
    <div class="row3"><div><label>New phone or email waits before it can confirm a bank change (hours)</label><input name="contact_cooling_hours" type="number" min="0" value="${w.contact_cooling_hours}" ${can ? '' : 'disabled'}></div><div><label>Re-check supplier accounts every (days, 0 = off)</label><input name="recheck_days" type="number" min="0" value="${w.recheck_days}" ${can ? '' : 'disabled'}></div><div><label>Call a supplier dormant after (days, 0 = off)</label><input name="dormant_days" type="number" min="0" value="${w.dormant_days}" ${can ? '' : 'disabled'}></div></div>
    <label><input type="checkbox" name="hold_overdue_recheck" value="1" style="width:auto" ${w.hold_overdue_recheck ? 'checked' : ''} ${can ? '' : 'disabled'}> Hold payments when an account re-check is overdue</label>
    <label><input type="checkbox" name="require_foreign_check" value="1" style="width:auto" ${w.require_foreign_check ? 'checked' : ''} ${can ? '' : 'disabled'}> Require a cross-border account check for accounts outside India</label>
    <label><input type="checkbox" name="benchmark_opt_in" value="1" style="width:auto" ${w.benchmark_opt_in ? 'checked' : ''} ${can ? '' : 'disabled'}> Add our figures, without our name, to the public benchmark</label>
    <h3>Notifications and platform integration</h3>
    <div class="row"><div><label>Weekly digest email</label><input name="digest_email" type="email" value="${esc(w.digest_email)}" ${can ? '' : 'disabled'}></div><div><label>Webhook URL (e.g. your Volopay integration)</label><input name="webhook_url" value="${esc(w.webhook_url)}" ${can ? '' : 'disabled'}></div></div>
    <label>Webhook signing secret</label><input name="webhook_secret" value="${esc(w.webhook_secret)}" ${can ? '' : 'disabled'}>
    ${can ? '<p><button>Save policy</button></p>' : '<p class="muted small">Only approvers can change policy.</p>'}</form>
    ${can && w.digest_email ? `<form method="post" action="/digest/send"><button class="secondary">Send digest now</button></form>` : ''}</div>` });
});

router.post('/settings', act((req) => {
  if (!['admin', 'approver', 'ca'].includes(req.user.role)) throw new S.RuleError('Only approvers can change policy.');
  const n = (k) => Math.max(0, Math.round(Number(req.body[k] || 0)));
  const url = String(req.body.webhook_url || '').trim();
  if (url && !/^https:\/\//.test(url) && !/^http:\/\/localhost/.test(url)) throw new S.RuleError('Webhook URL must use https.');
  run(`UPDATE workspaces SET cooling_off_hours = ?, first_payment_cap = ?, large_invoice_threshold = ?, invoice_window_days = ?, require_name_lookup = ?, network_opt_in = ?,
       treaty_module = ?, country = ?, retention_days = ?, digest_email = ?, webhook_url = ?, webhook_secret = ?,
       second_approval_over = ?, chase_hours = ?, contact_cooling_hours = ?, recheck_days = ?, dormant_days = ?, hold_overdue_recheck = ?, require_foreign_check = ?, benchmark_opt_in = ?, policy_version = policy_version + 1 WHERE id = ?`,
    n('cooling_off_hours'), n('first_payment_cap'), n('large_invoice_threshold'), Math.max(1, n('invoice_window_days')), req.body.require_name_lookup ? 1 : 0, req.body.network_opt_in ? 1 : 0,
    req.body.treaty_module ? 1 : 0, ['IN', 'SG', 'ID', 'PH', 'AU'].includes(req.body.country) ? req.body.country : 'IN', n('retention_days'),
    String(req.body.digest_email || '').trim() || null, url || null, String(req.body.webhook_secret || '').trim() || null,
    n('second_approval_over'), n('chase_hours'), n('contact_cooling_hours'), n('recheck_days'), n('dormant_days'), req.body.hold_overdue_recheck ? 1 : 0, req.body.require_foreign_check ? 1 : 0, req.body.benchmark_opt_in ? 1 : 0, req.ws.id);
  delete req.body.webhook_secret;
  audit(req.ws.id, req.user.email, 'user', 'policy.changed', null, null, req.body);
}, 'Policy saved.'));

// ---------- connect ----------
const SAMPLE_EMAIL = `From: Rakesh Mehta <accounts@acme-steel.in>
To: payables@shaktiauto.in
Subject: URGENT: Updated bank details for invoice INV-AS-2291

Dear Sir/Madam,

Please note our old account is under audit and should not be used.
Kindly release payment for invoice INV-AS-2291 (Rs 4,80,000) today itself
to our new account below. We will extend a 2% discount for early payment.

Account name: Global Trade Solutions
Account no: 7700112233445566
IFSC: ICIC0009999
Bank: ICICI Bank, Andheri East

Regards,
Rakesh Mehta
Accounts, Acme Steel Industries Pvt Ltd
+91 98200 11111`;

router.get('/connect', (req, res) => {
  const base = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || `${req.protocol}://${req.get('host')}`;
  const url = `${base}/mcp/${req.ws.mcp_token}`;
  page(req, res, { title: 'Connect Claude', active: 'connect', body: `<h1>Connect your Claude</h1><p class="sub">PayeeLock has no AI inside. Your own Claude reads emails and writes; PayeeLock keeps the holds, approvals and evidence after the chat ends.</p>
    <div class="card"><h2>Your connector link for ${esc(req.ws.name)}</h2><p><input class="mono" readonly value="${esc(url)}" onclick="this.select()"></p>
    <p class="small muted">Treat this link like a password: anyone with it can log requests into this workspace (but nobody can approve through it).</p>
    <h3>Steps</h3><ol><li>In Claude, open <b>Settings → Connectors</b> and choose <b>Add custom connector</b>.</li><li>Name it <b>PayeeLock</b> and paste the link above. No other settings needed.</li><li>In a chat, enable PayeeLock from the tools menu, then try a prompt below.</li></ol></div>
    <div class="grid g2"><div class="card"><h2>Try these prompts</h2><ol class="small">
      <li>"Here's an email we got from Acme Steel. Log it in PayeeLock and tell me if it's safe." (paste the sample)</li>
      <li>"The supplier confirmed on WhatsApp, approve it."  <span class="muted">(Claude has no approve tool)</span></li>
      <li>"Can we pay Acme ₹4.8 lakh today?"</li><li>"Screen this payment file before I upload it to the bank." (paste the CSV from Payment file)</li>
      <li>"Write a 5-line CFO note on this week's payment risks and save it."</li><li>"Draft a verification email to Acme's contact on file and save it as a draft."</li><li>"Log this invoice from Sai Castings" (an MSME supplier) → 45-day deadline flagged.</li><li>"Here is Shenzhen's new tax residency certificate, record it." → validity checked on each payment date.</li></ol>
      <p class="small">Developer contract: <a href="/docs">/docs</a> · Free public tools: <a href="/verify">check a payee</a>, <a href="/sop">bank-change policy template</a></p></div>
    <div class="card"><h2>Sample suspicious email</h2><pre class="email">${esc(SAMPLE_EMAIL)}</pre></div></div>
    <div class="card"><h2>Claude's tools</h2><table><tr><th>Tool</th><th>What it does</th></tr>
      ${[['list_vendors', 'Search the vendor master'], ['register_vendor', 'Add a supplier; bank details start on HOLD'], ['log_bank_change_request', 'Log a change from an email; rules run, status HOLD'], ['get_change_status', 'Status, flags, what is still needed'], ['check_payee_before_payment', 'Payment gate: ALLOW / HOLD / BLOCK with reason codes'], ['screen_payment_rows', 'Screen a bulk payment file'], ['list_pending_risks', 'Data for a CFO or weekly note'], ['save_note', 'Save analysis or drafts (never changes a decision)'], ['get_evidence_pack_link', 'Link to the auditor/insurer evidence pack'], ['log_invoice', 'Log an invoice you read; MSME 45-day, GST 180-day, ABN rules'], ['add_tax_document', 'Record a foreign supplier\'s TRC / Form 10F / DGT / 0901 with validity'], ['get_tax_status', 'Tax papers valid on a payment date + withholding deadlines'], ['run_bank_name_check', 'Automated bank name check (credit-metered)'], ['lookup_gstin', 'GST public search: status and legal name'], ['report_suspected_fraud', 'Record a fraud report and get the recall steps and letter'], ['get_recall_steps', 'Progress and recall letter for a fraud report'], ['review_supplier_list', 'Old, dormant, shared or employee-linked supplier details']].map(([t, d]) => `<tr><td class="mono">${t}</td><td>${d}</td></tr>`).join('')}
      <tr><td class="mono">REST: POST /api/v1/check-payee</td><td>Same gate for platforms (e.g. Volopay before a vendor payout). Bearer token = the connector token.</td></tr>
      <tr><td class="mono">REST: POST /api/v1/bank-changes</td><td>Send a vendor-submitted bank change here instead of auto-updating it; it goes on HOLD.</td></tr>
      <tr><td class="mono muted">approve / release / override</td><td><b>Not available to Claude, by design.</b> Emails can carry hidden instructions (prompt injection), so release of money stays with people.</td></tr></table></div>` });
});

// ---------- pricing (with fake-door Pro) ----------
router.get('/pricing', (req, res) => {
  const interest = get("SELECT count(*) AS c FROM audit WHERE action = 'pricing.pro_interest'").c;
  page(req, res, { title: 'Plans', active: 'pricing', body: `<h1>Plans</h1><p class="sub">Bank name checks are free from banks, so PayeeLock never charges for them. It charges for the enforced workflow, evidence and scale.</p>
    <div class="grid g4">
      <div class="card"><h2>Free</h2><div class="kpi">₹0</div><p class="small">One company. Unlimited suppliers, holds, callbacks, approvals, red flags, payment gate, evidence packs, Claude connector.</p></div>
      <div class="card"><h2>Pro</h2><div class="kpi">₹999<small>per company / month</small></div><p class="small">Payment-file screening at volume, supplier confirmation links, fraud-signal network, multi-entity, API name checks at cost.</p>
        <form method="post" action="/pricing/interest"><button>Upgrade to Pro</button></form></div>
      <div class="card"><h2>CA firm</h2><div class="kpi">₹9,999<small>per year, unlimited clients</small></div><p class="small">One login across client companies, white-label evidence packs for audit files.</p></div>
      <div class="card"><h2>Platform</h2><div class="kpi">Talk to us</div><p class="small">Embed the payment gate in your bill-pay or payout product via the REST API: check every vendor payout, and send vendor-submitted bank changes here instead of auto-updating them.</p></div>
    </div><div class="card small"><b>Automated bank name checks</b> (live, credit-metered; demo mode until provider keys are set): ₹10 per verified check (bank account name match + PAN), 10 free a month. Your bank's own RBI name look-up stays free and is recorded at no charge. Benchmarks: UK Confirmation of Payee resold at about £0.20 per check; Indian wholesale about ₹2.50 (Cashfree, third-party listing).</div><p class="small muted">Benchmarks: Zoho Books Professional and RazorpayX Core ₹1,499/month; Suvit ₹10,000/year for CA firms; Cashfree bank verification ~₹2.50/check. Pro interest so far: ${interest}. Name checks used this month: ${I.creditsThisMonth(req.ws.id).used} (${I.FREE_CHECKS_PER_MONTH} free).</p>` });
});
router.post('/pricing/interest', act((req) => { audit(req.ws.id, req.user.email, 'user', 'pricing.pro_interest', null, null, {}); }, 'Thanks! Pro is in early access; we will be in touch. (This click helps us measure demand.)'));

module.exports = { router, hashPw };
