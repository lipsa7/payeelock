// Core business logic. Used by both the MCP tools (Claude) and the web app (people).
// Fixed rules only. Claude can log, read and annotate; it can never approve or release.

const crypto = require('crypto');
const { all, get, run, now, audit } = require('./db');
const R = require('./rules');
const I = require('./integrations');
const C = require('./compliance');
const G = require('./safeguards');

const APPROVER_ROLES = new Set(['approver', 'admin', 'ca']);

const { RuleError } = G;

function workspace(id) { return get('SELECT * FROM workspaces WHERE id = ?', id); }

function vendorById(ws, id) { return get('SELECT * FROM vendors WHERE id = ? AND workspace_id = ?', Number(id), ws); }

function findVendor(ws, ref) {
  if (ref === undefined || ref === null || ref === '') return null;
  if (/^\d+$/.test(String(ref))) {
    const v = vendorById(ws, ref);
    if (v) return v;
  }
  const s = String(ref).trim();
  return get('SELECT * FROM vendors WHERE workspace_id = ? AND (lower(legal_name) = lower(?) OR lower(trade_name) = lower(?) OR gstin = upper(?))', ws, s, s, s)
    || get("SELECT * FROM vendors WHERE workspace_id = ? AND (lower(legal_name) LIKE lower(?) OR lower(trade_name) LIKE lower(?)) ORDER BY id LIMIT 1", ws, `%${s}%`, `%${s}%`);
}

function listVendors(ws, q) {
  if (q) return all("SELECT * FROM vendors WHERE workspace_id = ? AND (lower(legal_name) LIKE lower(?) OR lower(trade_name) LIKE lower(?) OR gstin LIKE upper(?)) ORDER BY legal_name", ws, `%${q}%`, `%${q}%`, `%${q}%`);
  return all('SELECT * FROM vendors WHERE workspace_id = ? ORDER BY legal_name', ws);
}

function mask(acct) {
  const a = R.normAccount(acct);
  if (!a) return '';
  return a.length <= 4 ? a : `${'•'.repeat(Math.min(6, a.length - 4))}${a.slice(-4)}`;
}

function sha256(s) { return crypto.createHash('sha256').update(s || '').digest('hex'); }

// ---------- Vendors ----------

function registerVendor(ws, data, actor, actorType) {
  const legal = (data.legal_name || '').trim();
  if (!legal) throw new RuleError('legal_name is required');
  const existing = get('SELECT id FROM vendors WHERE workspace_id = ? AND lower(legal_name) = lower(?)', ws, legal);
  if (existing) throw new RuleError(`A supplier named "${legal}" already exists (id ${existing.id}).`);
  const t = now();
  const info = run(`INSERT INTO vendors (workspace_id, legal_name, trade_name, country, gstin, pan, gst_status, email_domains,
      contact_name, contact_email, contact_phone, bank_status, created_by, created_at, updated_at, udyam, msme_category, abn, einvoice_id, incorporated_on)
      VALUES (?,?,?,?,?,?,?,?,?,?,?, 'NONE', ?, ?, ?, ?, ?, ?, ?, ?)`,
    ws, legal, data.trade_name || null, (data.country || 'IN').toUpperCase(), (data.gstin || '').toUpperCase() || null,
    (data.pan || '').toUpperCase() || null, 'UNCHECKED', R.splitDomains(data.email_domains).join(', ') || null,
    data.contact_name || null, data.contact_email || null, data.contact_phone || null, actor, t, t,
    (data.udyam || '').toUpperCase() || null, (data.msme_category || '').toUpperCase() || null, (data.abn || '').replace(/\s/g, '') || null, data.einvoice_id || null, data.incorporated_on || null);
  const id = Number(info.lastInsertRowid);
  audit(ws, actor, actorType, 'vendor.registered', 'vendor', id, { legal_name: legal });
  let request = null;
  if (data.bank_account) {
    // A first bank account is treated exactly like a change: it starts on HOLD.
    request = createChangeRequest(ws, id, {
      new_account: data.bank_account, new_routing: data.bank_routing, new_bank_country: data.bank_country || data.country,
      new_account_name: data.bank_account_name, new_bank_name: data.bank_name,
      sender_email: data.contact_email, claimed_reason: 'Initial bank details at supplier registration',
    }, actor, actorType, actorType === 'claude' ? 'claude' : 'web');
  }
  return { vendor: vendorById(ws, id), request };
}

const CONTACT_FIELDS = ['contact_email', 'contact_phone', 'email_domains'];

function updateVendor(ws, id, data, user) {
  const v = vendorById(ws, id);
  if (!v) throw new RuleError('Supplier not found');
  const changes = {};
  const fields = ['legal_name', 'trade_name', 'country', 'gstin', 'pan', 'gst_status', 'contact_name', 'contact_email', 'contact_phone', 'email_domains', 'udyam', 'msme_category', 'abn', 'einvoice_id', 'incorporated_on'];
  for (const f of fields) {
    if (data[f] === undefined) continue;
    let val = String(data[f]).trim();
    if (['gstin', 'pan', 'country', 'gst_status', 'udyam', 'msme_category'].includes(f)) val = val.toUpperCase();
    if (f === 'abn') val = val.replace(/\s/g, '');
    if (f === 'email_domains') val = R.splitDomains(val).join(', ');
    if ((v[f] || '') !== val) changes[f] = { from: v[f], to: val };
  }
  // Contact details on file are what callbacks rely on, so changing them needs a second person.
  const contactChanges = Object.fromEntries(Object.entries(changes).filter(([f]) => CONTACT_FIELDS.includes(f)));
  const otherChanges = Object.fromEntries(Object.entries(changes).filter(([f]) => !CONTACT_FIELDS.includes(f)));
  for (const [f, c] of Object.entries(otherChanges)) run(`UPDATE vendors SET ${f} = ?, updated_at = ? WHERE id = ?`, c.to || null, now(), id);
  if (Object.keys(otherChanges).length) audit(ws, user.email, 'user', 'vendor.edited', 'vendor', id, otherChanges);
  let pendingContact = null;
  if (Object.keys(contactChanges).length) {
    const info = run('INSERT INTO contact_changes (workspace_id, vendor_id, changes, proposed_by, proposed_at) VALUES (?,?,?,?,?)', ws, id, JSON.stringify(contactChanges), user.email, now());
    pendingContact = Number(info.lastInsertRowid);
    audit(ws, user.email, 'user', 'vendor.contact_change_proposed', 'vendor', id, contactChanges);
  }
  // Re-run rules on any open request for this supplier.
  for (const r of all("SELECT id FROM change_requests WHERE vendor_id = ? AND status = 'HOLD'", id)) recompute(r.id);
  return { vendor: vendorById(ws, id), changes, pendingContact };
}

function decideContactChange(ws, changeId, user, approve) {
  const c = get("SELECT * FROM contact_changes WHERE id = ? AND workspace_id = ? AND status = 'PENDING'", Number(changeId), ws);
  if (!c) throw new RuleError('No pending contact change');
  if (!APPROVER_ROLES.has(user.role)) throw new RuleError('Only an approver can approve contact changes.');
  if (c.proposed_by === user.email) throw new RuleError('Segregation of duties: a different person must approve a contact change you proposed.');
  const changes = JSON.parse(c.changes);
  if (approve) {
    const v = vendorById(ws, c.vendor_id), rd = G.contactReadiness(c, v);
    if (rd.checks.some(x => x.logged_by === user.email)) throw new RuleError('Segregation of duties: a different person must approve a contact change you confirmed.');
    if (!rd.ready) throw new RuleError(`Cannot approve yet: ${rd.missing.join(' ')}`);
    // New contacts wait before they can be used to confirm a bank change.
    const until = new Date(Date.now() + workspace(ws).contact_cooling_hours * 3600000).toISOString();
    if (changes.contact_phone) run('UPDATE vendors SET phone_usable_at = ? WHERE id = ?', until, v.id);
    if (changes.contact_email) run('UPDATE vendors SET email_usable_at = ? WHERE id = ?', until, v.id);
    run('UPDATE vendors SET contact_changed_at = ? WHERE id = ?', now(), v.id);
  }
  if (approve) for (const [f, ch] of Object.entries(changes)) run(`UPDATE vendors SET ${f} = ?, updated_at = ? WHERE id = ?`, ch.to || null, now(), c.vendor_id);
  run('UPDATE contact_changes SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?', approve ? 'APPROVED' : 'REJECTED', user.email, now(), c.id);
  audit(ws, user.email, 'user', approve ? 'vendor.contact_changed' : 'vendor.contact_change_rejected', 'vendor', c.vendor_id, changes);
  for (const r of all("SELECT id FROM change_requests WHERE vendor_id = ? AND status = 'HOLD'", c.vendor_id)) recompute(r.id);
}

// ---------- Change requests ----------

function knownBad(ws, account, routing) {
  const h = R.accountHash(account, routing);
  const local = get("SELECT id FROM change_requests WHERE workspace_id = ? AND status = 'BLOCKED' AND block_withdrawn = 0 AND upper(replace(new_account,' ','')) = ?", ws, R.normAccount(account));
  const w = workspace(ws);
  let network = 0;
  if (w && w.network_opt_in) {
    network = G.networkReports(h, ws);
  }
  return { local: !!local, network };
}

function contextFor(ws, vendor, req) {
  const w = workspace(ws);
  const acct = R.normAccount(req.new_account);
  const window = new Date(Date.now() + w.invoice_window_days * 86400000).toISOString().slice(0, 10);
  const openInvoices = all("SELECT * FROM invoices WHERE vendor_id = ? AND status = 'OPEN' AND (due_date IS NULL OR due_date <= ?)", vendor.id, window);
  const otherVendorsWithAccount = all('SELECT id, legal_name, bank_account FROM vendors WHERE workspace_id = ? AND id != ?', ws, vendor.id)
    .filter(v => v.bank_account && R.normAccount(v.bank_account) === acct);
  const employeesWithAccount = all('SELECT * FROM employees WHERE workspace_id = ?', ws).filter(e => R.normAccount(e.bank_account) === acct);
  const bad = knownBad(ws, req.new_account, req.new_routing);
  let confirmedElsewhere = 0;
  if (w.network_opt_in && vendor.gstin) {
    confirmedElsewhere = get('SELECT count(*) AS c FROM network_confirmed WHERE hash = ? AND gstin_hash = ? AND workspace_id != ?', R.accountHash(req.new_account), R.gstinHash(vendor.gstin), ws).c;
  }
  return { vendor, request: req, policy: w, openInvoices, otherVendorsWithAccount, employeesWithAccount, knownBadLocal: bad.local, knownBadNetwork: bad.network, confirmedElsewhere,
    contactRecentlyChanged: vendor.contact_changed_at && Date.now() - new Date(vendor.contact_changed_at) < 30 * 86400000 ? vendor.contact_changed_at : null,
    contactChangePending: !!get("SELECT 1 AS x FROM contact_changes WHERE vendor_id = ? AND status = 'PENDING'", vendor.id),
    verificationFailed: !!(req.id && get("SELECT 1 AS x FROM callbacks WHERE request_id = ? AND outcome IN ('PASSCODE_FAILED', 'CHALLENGE_FAILED')", req.id)),
    accountSignal: G.worstSignal(ws, 'ACCOUNT', req.new_account), phoneSignal: G.worstSignal(ws, 'PHONE', vendor.contact_phone) };
}

function createChangeRequest(ws, vendorId, data, actor, actorType, source) {
  const vendor = vendorById(ws, vendorId);
  if (!vendor) throw new RuleError('Supplier not found. Register the supplier first.');
  if (!data.new_account) throw new RuleError('new_account is required');
  const open = get("SELECT id FROM change_requests WHERE vendor_id = ? AND status = 'HOLD' AND upper(replace(new_account,' ','')) = ?", vendor.id, R.normAccount(data.new_account));
  if (open) return getRequest(ws, open.id);
  const req = {
    new_account: R.normAccount(data.new_account), new_routing: (data.new_routing || '').toUpperCase().trim() || null,
    new_bank_country: (data.new_bank_country || '').toUpperCase().trim() || null, new_account_name: data.new_account_name || null,
    new_bank_name: data.new_bank_name || null, sender_email: (data.sender_email || '').trim().toLowerCase() || null,
    received_at: data.received_at || now(), raw_email: data.raw_email || null, claimed_reason: data.claimed_reason || null,
    amount_mentioned: data.amount_mentioned ? Math.round(Number(data.amount_mentioned)) : null,
    einvoice_id: data.einvoice_id || null, account_opened_on: data.account_opened_on || null,
  };
  const { flags, risk } = R.evaluateChange(contextFor(ws, vendor, req));
  const t = now();
  const info = run(`INSERT INTO change_requests (workspace_id, vendor_id, new_account, new_routing, new_bank_country, new_account_name, new_bank_name,
      sender_email, received_at, raw_email, raw_email_sha256, claimed_reason, amount_mentioned, source, requested_by, status, risk, flags, created_at, updated_at, einvoice_id, account_opened_on)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'HOLD', ?, ?, ?, ?, ?, ?)`,
    ws, vendor.id, req.new_account, req.new_routing, req.new_bank_country, req.new_account_name, req.new_bank_name,
    req.sender_email, req.received_at, req.raw_email, req.raw_email ? sha256(req.raw_email) : null, req.claimed_reason,
    req.amount_mentioned, source, actor, risk, JSON.stringify(flags), t, t, req.einvoice_id, req.account_opened_on);
  const id = Number(info.lastInsertRowid);
  I.emitWebhook(ws, 'bank_change.held', { request_id: id, vendor_id: vendor.id, vendor: vendor.legal_name, risk, flags: flags.map(f => f.code) });
  if (vendor.bank_status === 'NONE') run("UPDATE vendors SET bank_status = 'HOLD' WHERE id = ?", vendor.id);
  audit(ws, actor, actorType, 'change.logged', 'change_request', id, { status: 'HOLD', risk, flags: flags.map(f => f.code) });
  if (data.claude_summary) addNote(ws, { request_id: id, kind: 'claude_analysis', body: data.claude_summary }, actor, actorType);
  return getRequest(ws, id);
}

function recompute(requestId) {
  const r = get('SELECT * FROM change_requests WHERE id = ?', requestId);
  if (!r || r.status !== 'HOLD') return;
  const vendor = get('SELECT * FROM vendors WHERE id = ?', r.vendor_id);
  const { flags, risk } = R.evaluateChange(contextFor(r.workspace_id, vendor, r));
  run('UPDATE change_requests SET flags = ?, risk = ?, updated_at = ? WHERE id = ?', JSON.stringify(flags), risk, now(), requestId);
}

const EDITABLE_REQUEST_FIELDS = ['new_account', 'new_routing', 'new_bank_country', 'new_account_name', 'new_bank_name', 'sender_email', 'claimed_reason', 'amount_mentioned', 'einvoice_id', 'account_opened_on'];

function updateRequest(ws, id, data, user) {
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Only requests on HOLD can be edited.');
  const changes = {};
  for (const f of EDITABLE_REQUEST_FIELDS) {
    if (data[f] === undefined) continue;
    let val = String(data[f]).trim();
    if (['new_routing', 'new_bank_country'].includes(f)) val = val.toUpperCase();
    if (f === 'new_account') val = R.normAccount(val);
    if (f === 'sender_email') val = val.toLowerCase();
    if (f === 'amount_mentioned') val = val ? String(Math.round(Number(val))) : '';
    if (String(r[f] ?? '') !== val) changes[f] = { from: r[f], to: val };
  }
  for (const [f, c] of Object.entries(changes)) run(`UPDATE change_requests SET ${f} = ? WHERE id = ?`, c.to === '' ? null : c.to, id);
  if (Object.keys(changes).length) {
    // Editing bank fields invalidates prior confirmations.
    if (changes.new_account || changes.new_routing || changes.new_account_name) {
      run("UPDATE change_requests SET name_lookup = 'NOT_DONE', name_lookup_name = NULL, name_check_code = NULL, name_check_reference = NULL, chase_email = NULL, chase_token = NULL, chase_count = 0, chase_last_at = NULL, chase_answer = NULL, chase_answered_at = NULL WHERE id = ?", id);
      run('UPDATE change_requests SET first_approval_by = NULL, first_approval_at = NULL WHERE id = ?', id);
      run("UPDATE callbacks SET outcome = 'SUPERSEDED' WHERE request_id = ? AND outcome = 'CONFIRMED'", id);
      run("UPDATE confirm_links SET response = 'SUPERSEDED' WHERE request_id = ? AND response = 'CONFIRMED'", id);
    }
    audit(ws, user.email, 'user', 'change.edited', 'change_request', id, changes);
    recompute(id);
  }
  return getRequest(ws, id);
}

function getRequestRow(ws, id) {
  const r = get('SELECT * FROM change_requests WHERE id = ? AND workspace_id = ?', Number(id), ws);
  if (!r) throw new RuleError('Change request not found');
  return r;
}

function readiness(r, vendor, w) {
  const callbacks = all('SELECT * FROM callbacks WHERE request_id = ? ORDER BY id', r.id);
  const links = all('SELECT * FROM confirm_links WHERE request_id = ? ORDER BY id', r.id);
  const flags = JSON.parse(r.flags);
  const missing = [];
  const cbOk = callbacks.some(c => c.outcome === 'CONFIRMED');
  const linkOk = links.some(l => l.response === 'CONFIRMED');
  const confirmedOOB = cbOk || linkOk;
  if (r.risk === 'high' && confirmedOOB && !(cbOk && linkOk)) {
    // Voice and video can be faked, so high-risk changes need two independent channels.
    missing.push({ code: 'NEEDS_SECOND_CHANNEL', message: 'High-risk change: confirm on both channels on file (callback AND supplier confirmation link), because a call alone can be deepfaked.' });
  }
  if (!confirmedOOB) missing.push({ code: 'NEEDS_OUT_OF_BAND_CONFIRMATION', message: `Confirm with the supplier using the contact already on file (${vendor.contact_phone || 'no phone'} / ${vendor.contact_email || 'no email'}), by callback or confirmation link.` });
  const domestic = (r.new_bank_country || vendor.country) === 'IN';
  const closeOk = r.name_lookup === 'CLOSE_MATCH' && cbOk && linkOk;
  if (r.name_lookup === 'CLOSE_MATCH' && !closeOk && domestic && w.require_name_lookup) {
    missing.push({ code: 'CLOSE_MATCH_NEEDS_TWO_CHANNELS', message: 'Bank name is only a close match: confirm on both channels on file (callback and supplier link) before approving.' });
  } else if (w.require_name_lookup && domestic && r.name_lookup !== 'MATCH' && !closeOk) {
    missing.push({ code: r.name_lookup === 'MISMATCH' ? 'NAME_LOOKUP_MISMATCH' : 'NEEDS_NAME_LOOKUP', message: r.name_lookup === 'MISMATCH' ? 'Bank name look-up returned a different name.' : "Record the result of your bank's free beneficiary name look-up (RBI NEFT/RTGS)." });
  }
  if (!domestic) {
    // Cross-border accounts have no domestic name look-up; the answer comes from the beneficiary bank and can take a day.
    if (r.name_lookup === 'MISMATCH') missing.push({ code: 'NAME_LOOKUP_MISMATCH', message: r.name_check_code === 'CLOSED' ? 'The beneficiary bank says this account is closed or does not exist.' : 'The beneficiary bank says the account belongs to a different name.' });
    else if (r.name_lookup === 'PENDING') missing.push({ code: 'NAME_CHECK_PENDING', message: `On hold until the bank abroad answers the account check.${r.chase_answer ? ' An answer has arrived: check it and record it.' : r.chase_email ? ` Automatic follow-ups sent: ${r.chase_count}.` : ''}` });
    else if (r.name_lookup === 'INCOMPLETE') missing.push({ code: 'NAME_CHECK_INCOMPLETE', message: 'The bank abroad needs more or corrected details. Fix them and ask again.' });
    else if (r.name_lookup === 'UNAVAILABLE' && !(cbOk && linkOk)) missing.push({ code: 'NO_BANK_ANSWER_NEEDS_TWO_CHANNELS', message: 'The bank abroad could not or would not confirm the account: confirm by callback and supplier link before approving.' });
    else if (r.name_lookup === 'CLOSE_MATCH' && !closeOk) missing.push({ code: 'CLOSE_MATCH_NEEDS_TWO_CHANNELS', message: 'The beneficiary bank says the name is only a close match: confirm by callback and supplier link before approving.' });
    else if (w.require_foreign_check && r.name_lookup === 'NOT_DONE') missing.push({ code: 'NEEDS_CROSS_BORDER_CHECK', message: 'Your policy needs a cross-border account check (e.g. Swift Payment Pre-validation or iPiD, through your bank or provider).' });
  }
  const critical = flags.filter(f => f.severity === 'critical');
  if (critical.length) missing.push({ code: 'CRITICAL_FLAG', message: `Critical flag(s) cannot be approved: ${critical.map(f => f.code).join(', ')}. Reject instead.` });
  return { callbacks, links, flags, missing, ready: missing.length === 0 };
}

function getRequest(ws, id) {
  const r = getRequestRow(ws, id);
  const vendor = vendorById(ws, r.vendor_id);
  const w = workspace(ws);
  const rd = readiness(r, vendor, w);
  const notes = all('SELECT * FROM notes WHERE request_id = ? ORDER BY id', r.id);
  return { ...r, flags: rd.flags, vendor, callbacks: rd.callbacks, links: rd.links, notes, missing: rd.missing, ready: rd.ready };
}

// Swift beneficiary-verification codes, and the plain words used by other providers.
const CROSS_BORDER_CODES = { MTCH: 'MATCH', MBAM: 'CLOSE_MATCH', NMTC: 'MISMATCH', NOAP: 'UNAVAILABLE', REFUSED: 'UNAVAILABLE', TIMEOUT: 'UNAVAILABLE', INCOMPLETE: 'INCOMPLETE', CLOSED: 'MISMATCH', PENDING: 'PENDING' };
// The follow-up address must belong to the bank or provider, never to the supplier or whoever sent the request.
function chaseAddress(email, vendor, r) {
  const e = String(email || '').trim().toLowerCase();
  if (!e) return null;
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) throw new RuleError('Enter a valid email for the bank or provider.');
  const d = R.emailDomain(e);
  if (R.FREE_MAIL.has(d)) throw new RuleError('Use the bank or provider\'s own email address, not a free email service.');
  if ([...R.splitDomains(vendor.email_domains), R.emailDomain(vendor.contact_email), R.emailDomain(r.sender_email)].includes(d)) throw new RuleError('This is the supplier\'s or the sender\'s address. The question must go to the bank or provider.');
  return e;
}
function recordCrossBorderCheck(ws, id, data, user) {
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Request is closed.');
  const code = String(data.code || '').toUpperCase(), result = CROSS_BORDER_CODES[code];
  if (!result) throw new RuleError('Choose one of the listed answers.');
  const ref = String(data.reference || '').trim();
  if (!ref) throw new RuleError('Enter the provider and its reference, so the check can be proved later.');
  const chase = result === 'PENDING' ? chaseAddress(data.chase_email, vendorById(ws, r.vendor_id), r) : null;
  run(`UPDATE change_requests SET name_lookup = ?, name_lookup_name = ?, name_lookup_by = ?, name_check_code = ?, name_check_reference = ?, updated_at = ?,
    chase_email = ?, chase_token = ?, chase_count = 0, chase_last_at = ?, chase_answer = NULL, chase_answered_at = NULL WHERE id = ?`,
    result, data.name || null, user.email, code, ref, now(), chase, chase ? crypto.randomBytes(18).toString('base64url') : null, chase ? now() : null, id);
  audit(ws, user.email, 'user', 'change.cross_border_check', 'change_request', id, { code, result, name: data.name, reference: ref });
  return getRequest(ws, id);
}

// Automatic question to the bank or provider: "is the answer available yet?"
const MAX_CHASES = 14;
async function sendChase(ws, id, actor, actorType) {
  const r = getRequestRow(ws, id), w = workspace(ws), v = vendorById(ws, r.vendor_id);
  if (r.status !== 'HOLD' || r.name_lookup !== 'PENDING' || !r.chase_email || r.chase_answer) throw new RuleError('Nothing to follow up on this request.');
  if (r.chase_count >= MAX_CHASES) throw new RuleError(`${MAX_CHASES} follow-ups already sent. Contact the bank or provider directly.`);
  const base = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || `http://localhost:${process.env.PORT || 3000}`;
  run('UPDATE change_requests SET chase_count = chase_count + 1, chase_last_at = ? WHERE id = ?', now(), r.id);
  const m = await I.sendEmail(ws, 'bank_check_follow_up', r.chase_email, `Is the account check available yet? Ref ${r.name_check_reference}`,
    `Hello,\n\n${w.name} asked you to check a bank account. Is the answer available yet?\n\nYour reference: ${r.name_check_reference}\nAccount holder: ${v.legal_name}\nAccount ending: ${r.new_account.slice(-4)}\nBank country: ${r.new_bank_country || v.country}\n\nPlease answer here:\n${base}/bank-check/${r.chase_token}\n\nThe payment stays on hold until you answer.\n\n${w.name}`);
  audit(ws, actor, actorType, 'change.bank_check_followed_up', 'change_request', r.id, { to: r.chase_email, follow_up: r.chase_count + 1, sent: m.sent });
  return m;
}
function chaseByToken(token) {
  const r = token && get("SELECT * FROM change_requests WHERE chase_token = ? AND status = 'HOLD' AND name_lookup = 'PENDING'", String(token));
  return r ? { r, vendor: vendorById(r.workspace_id, r.vendor_id), workspace: workspace(r.workspace_id) } : null;
}
// The reply is only a proposal. A person must check and record it before it counts.
function answerChase(token, d) {
  const x = chaseByToken(token);
  if (!x) throw new RuleError('This question is closed.');
  if (x.r.chase_answer) throw new RuleError('An answer was already received.');
  const code = String(d.code || '').toUpperCase();
  if (!CROSS_BORDER_CODES[code]) throw new RuleError('Choose an answer.');
  const from = String(d.responder || '').trim().slice(0, 120);
  if (!from) throw new RuleError('Enter your name.');
  if (code !== 'PENDING') run('UPDATE change_requests SET chase_answer = ?, chase_answered_at = ? WHERE id = ?', JSON.stringify({ code, name: String(d.name || '').slice(0, 200), responder: from }), now(), x.r.id);
  audit(x.r.workspace_id, `bank:${x.r.chase_email}`, 'bank', code === 'PENDING' ? 'change.bank_says_not_yet' : 'change.bank_answered', 'change_request', x.r.id, { code, name: d.name, responder: from });
}

function recordNameLookup(ws, id, result, name, user) {
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Request is closed.');
  if (!['MATCH', 'CLOSE_MATCH', 'MISMATCH', 'UNAVAILABLE'].includes(result)) throw new RuleError('Invalid result');
  run('UPDATE change_requests SET name_lookup = ?, name_lookup_name = ?, name_lookup_by = ?, updated_at = ? WHERE id = ?', result, name || null, user.email, now(), id);
  audit(ws, user.email, 'user', 'change.name_lookup', 'change_request', id, { result, name });
  return getRequest(ws, id);
}

function logCallback(ws, id, data, user) {
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Request is closed.');
  const vendor = vendorById(ws, r.vendor_id);
  if (!['phone', 'whatsapp', 'email'].includes(data.channel)) throw new RuleError('Invalid channel');
  const onFile = data.channel === 'email' ? vendor.contact_email : vendor.contact_phone;
  if (!onFile) throw new RuleError(`No ${data.channel} on file for this supplier. An approver must add one first.`);
  if ((data.contact_used || '').replace(/\s/g, '') !== onFile.replace(/\s/g, '')) {
    throw new RuleError('Callbacks only count when made to the contact already on file, never to one given in the request.');
  }
  if (!['CONFIRMED', 'DENIED', 'NO_ANSWER'].includes(data.outcome)) throw new RuleError('Invalid outcome');
  const answers = G.readChallenges(vendor, r, data.answers);
  const save = (outcome, passcodeChecked) => run('INSERT INTO callbacks (request_id, channel, contact_used, spoke_to, outcome, notes, logged_by, logged_at, started_by, passcode_checked, challenges) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
    id, data.channel, onFile, data.spoke_to || null, outcome, data.notes || null, user.email, now(), data.started_by || null, passcodeChecked ? 1 : 0, JSON.stringify(answers));
  if (data.outcome === 'CONFIRMED') {
    const fail = (outcome, message) => { save(outcome); audit(ws, user.email, 'user', 'change.callback_failed', 'change_request', id, { why: outcome }); recompute(id); throw new RuleError(message); };
    G.assertContactUsable(vendor, data.channel);
    if (data.started_by !== 'us') throw new RuleError('A confirmation only counts if your team started the contact. Hang up and call the number on file.');
    const live = data.channel === 'phone';
    if (vendor.passcode_hash) {
      if (!live) throw new RuleError('This supplier has a passcode. Make a phone call and ask for it; never ask for it in writing.');
      if (get("SELECT count(*) AS c FROM callbacks WHERE request_id = ? AND outcome = 'PASSCODE_FAILED'", id).c >= 3) throw new RuleError('Three wrong passcodes already. Reject or block this request.');
      if (!G.passcodeOk(vendor, data.passcode)) fail('PASSCODE_FAILED', 'The supplier passcode was wrong or missing, so this call does not count. The failure is logged.');
    }
    if (answers.some(a => a.result === 'wrong')) fail('CHALLENGE_FAILED', 'A challenge question was answered wrongly, so this call does not count. The failure is logged.');
    if (['high', 'critical'].includes(r.risk)) {
      if (!live) throw new RuleError('High-risk change: the callback must be a phone call, so the caller can answer unscripted questions.');
      if (answers.filter(a => a.result === 'correct').length < 2) throw new RuleError('High-risk change: at least 2 challenge questions must be answered correctly on the call.');
    }
    save('CONFIRMED', !!vendor.passcode_hash);
  } else save(data.outcome);
  audit(ws, user.email, 'user', 'change.callback_logged', 'change_request', id, { channel: data.channel, outcome: data.outcome, spoke_to: data.spoke_to });
  if (data.outcome === 'DENIED') block(ws, id, user.email, 'user', 'Supplier denied the change on a callback to the contact on file.');
  return getRequest(ws, id);
}

function createConfirmLink(ws, id, user) {
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Request is closed.');
  const vendor = vendorById(ws, r.vendor_id);
  if (!vendor.contact_email) throw new RuleError('No email on file for this supplier.');
  G.assertContactUsable(vendor, 'email');
  const token = crypto.randomBytes(18).toString('base64url');
  run('INSERT INTO confirm_links (request_id, token, sent_to, created_by, created_at) VALUES (?,?,?,?,?)', id, token, vendor.contact_email, user.email, now());
  audit(ws, user.email, 'user', 'change.confirm_link_created', 'change_request', id, { sent_to: vendor.contact_email });
  return { token, sent_to: vendor.contact_email };
}

function confirmLinkInfo(token) {
  const l = get('SELECT * FROM confirm_links WHERE token = ?', token);
  if (!l) return null;
  const r = get('SELECT * FROM change_requests WHERE id = ?', l.request_id);
  const vendor = get('SELECT * FROM vendors WHERE id = ?', r.vendor_id);
  const w = workspace(r.workspace_id);
  return { link: l, request: r, vendor, workspace: w };
}

function respondConfirmLink(token, response, responderName) {
  const info = confirmLinkInfo(token);
  if (!info) throw new RuleError('Link not found');
  if (info.link.responded_at) throw new RuleError('This link has already been used.');
  if (!['CONFIRMED', 'DENIED'].includes(response)) throw new RuleError('Invalid response');
  run('UPDATE confirm_links SET responded_at = ?, response = ?, responder_name = ? WHERE id = ?', now(), response, responderName || null, info.link.id);
  const ws = info.request.workspace_id;
  audit(ws, `supplier:${info.link.sent_to}`, 'supplier', 'change.supplier_responded', 'change_request', info.request.id, { response, responder: responderName });
  if (response === 'DENIED' && info.request.status === 'HOLD') block(ws, info.request.id, `supplier:${info.link.sent_to}`, 'supplier', 'Supplier denied the change via the confirmation link sent to the email on file.');
  return response;
}

function block(ws, id, actor, actorType, reason, role) {
  const r = getRequestRow(ws, id);
  run("UPDATE change_requests SET status = 'BLOCKED', decided_by = ?, decided_at = ?, decision_reason = ?, updated_at = ? WHERE id = ?", actor, now(), reason, now(), id);
  const w = workspace(ws);
  // Shared with other customers only when there is evidence, never on a hunch.
  const basis = w.network_opt_in ? G.shareBasis(r, actor, actorType, reason, role) : null;
  if (basis) G.shareBlocked(ws, r, actor, basis, reason);
  const vendor = vendorById(ws, r.vendor_id);
  if (vendor.bank_status === 'HOLD' && !vendor.bank_account) run("UPDATE vendors SET bank_status = 'NONE' WHERE id = ?", vendor.id);
  audit(ws, actor, actorType, 'change.blocked', 'change_request', id, { reason, shared_to_network: !!basis, basis });
  I.emitWebhook(ws, 'bank_change.blocked', { request_id: id, vendor_id: r.vendor_id, reason });
}

// Money riding on this change: open invoices for the supplier, or the amount in the message if larger.
function amountAtStake(r) {
  return Math.max(get("SELECT COALESCE(sum(amount), 0) AS s FROM invoices WHERE vendor_id = ? AND status = 'OPEN'", r.vendor_id).s, r.amount_mentioned || 0);
}
function needsSecondApproval(ws, r) { const lim = workspace(ws).second_approval_over; return lim > 0 && amountAtStake(r) >= lim; }

function approve(ws, id, user, reason, opts = {}) {
  recompute(Number(getRequestRow(ws, id).id)); // decide on today's signals, not those of the day it was logged
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Request is not on hold.');
  if (!APPROVER_ROLES.has(user.role)) throw new RuleError('Your role cannot approve bank changes.');
  const vendor = vendorById(ws, r.vendor_id);
  const w = workspace(ws);
  const rd = readiness(r, vendor, w);
  if (!rd.ready) throw new RuleError(`Cannot approve yet: ${rd.missing.map(m => m.message).join(' ')}`);
  if (r.requested_by === user.email) throw new RuleError('Segregation of duties: the person who logged the request cannot approve it.');
  const loggers = new Set([...rd.callbacks.map(c => c.logged_by), ...rd.links.map(l => l.created_by)]);
  if (loggers.has(user.email)) throw new RuleError('Segregation of duties: the person who did the callback or sent the confirmation link cannot approve.');
  if (r.name_lookup === 'CLOSE_MATCH' && String(reason || '').trim().length < 10) throw new RuleError('The bank name is only a close match: write why you accept it (at least 10 characters).');
  if (!opts.no_live_session) throw new RuleError('Confirm that you are not approving during a call, chat or video meeting the requester started. If you are, end it first.');
  run('UPDATE change_requests SET live_session_ruled_out = 1 WHERE id = ?', id);
  if (needsSecondApproval(ws, r)) {
    if (!r.first_approval_by) {
      run('UPDATE change_requests SET first_approval_by = ?, first_approval_at = ? WHERE id = ?', user.email, now(), id);
      audit(ws, user.email, 'user', 'change.first_approval', 'change_request', id, { amount_at_stake: amountAtStake(r), reason });
      return getRequest(ws, id);
    }
    if (r.first_approval_by === user.email) throw new RuleError('You gave the first approval. A second, different approver must also approve because of the amount.');
  }
  const t = now();
  const release = new Date(Date.now() + w.cooling_off_hours * 3600000).toISOString();
  run("UPDATE change_requests SET status = 'APPROVED', decided_by = ?, decided_at = ?, decision_reason = ?, updated_at = ? WHERE id = ?", user.email, t, reason || null, t, id);
  run(`UPDATE vendors SET bank_account = ?, bank_routing = ?, bank_country = ?, bank_account_name = ?, bank_status = 'VERIFIED',
       bank_verified_at = ?, last_rechecked_at = NULL, recheck_status = NULL, release_at = ?, first_payment_done = 0, updated_at = ? WHERE id = ?`,
    r.new_account, r.new_routing, r.new_bank_country || vendor.country, r.new_account_name, t, release, t, vendor.id);
  audit(ws, user.email, 'user', 'change.approved', 'change_request', id, { release_at: release, policy_version: w.policy_version, live_session_ruled_out: true, name_check: r.name_lookup });
  if (w.network_opt_in && vendor.gstin && rd.links.some(l => l.response === 'CONFIRMED')) {
    run('INSERT OR IGNORE INTO network_confirmed (hash, gstin_hash, workspace_id, created_at) VALUES (?,?,?,?)', R.accountHash(r.new_account), R.gstinHash(vendor.gstin), ws, t);
  }
  I.emitWebhook(ws, 'bank_change.approved', { request_id: id, vendor_id: vendor.id, release_at: release });
  return getRequest(ws, id);
}

function reject(ws, id, user, reason, fraud) {
  const r = getRequestRow(ws, id);
  if (r.status !== 'HOLD') throw new RuleError('Request is not on hold.');
  if (fraud) { block(ws, id, user.email, 'user', reason || 'Marked as suspected fraud', user.role); return getRequest(ws, id); }
  run("UPDATE change_requests SET status = 'REJECTED', decided_by = ?, decided_at = ?, decision_reason = ?, updated_at = ? WHERE id = ?", user.email, now(), reason || null, now(), id);
  audit(ws, user.email, 'user', 'change.rejected', 'change_request', id, { reason });
  I.emitWebhook(ws, 'bank_change.rejected', { request_id: id, vendor_id: r.vendor_id, reason });
  return getRequest(ws, id);
}

function earlyRelease(ws, vendorId, user, reason) {
  const v = vendorById(ws, vendorId);
  if (!v) throw new RuleError('Supplier not found');
  if (!APPROVER_ROLES.has(user.role)) throw new RuleError('Only an approver can end a cooling-off period early.');
  if (!reason || reason.trim().length < 10) throw new RuleError('Give a reason (at least 10 characters); it goes in the audit log and evidence pack.');
  if (!v.release_at || new Date(v.release_at) <= new Date()) throw new RuleError('No cooling-off period is running.');
  const last = get("SELECT decided_by FROM change_requests WHERE vendor_id = ? AND status = 'APPROVED' ORDER BY decided_at DESC LIMIT 1", v.id);
  if (last && last.decided_by === user.email) throw new RuleError('Segregation of duties: the person who approved the change cannot also cut its cooling-off short.');
  run('UPDATE vendors SET release_at = ? WHERE id = ?', now(), v.id);
  audit(ws, user.email, 'user', 'vendor.cooling_off_released_early', 'vendor', v.id, { reason, was_until: v.release_at });
}

function markFirstPayment(ws, vendorId, user) {
  const v = vendorById(ws, vendorId);
  if (!v) throw new RuleError('Supplier not found');
  run('UPDATE vendors SET first_payment_done = 1 WHERE id = ?', v.id);
  audit(ws, user.email, 'user', 'vendor.first_payment_confirmed', 'vendor', v.id, {});
}

function addNote(ws, data, actor, actorType) {
  if (!data.body) throw new RuleError('body is required');
  const kinds = ['claude_analysis', 'verification_draft', 'cfo_note', 'auditor_narrative', 'comment'];
  const kind = kinds.includes(data.kind) ? data.kind : 'comment';
  if (data.request_id) getRequestRow(ws, data.request_id);
  run('INSERT INTO notes (workspace_id, request_id, vendor_id, kind, body, author, created_at) VALUES (?,?,?,?,?,?,?)',
    ws, data.request_id || null, data.vendor_id || null, kind, String(data.body).slice(0, 20000), actor, now());
  audit(ws, actor, actorType, 'note.added', data.request_id ? 'change_request' : 'vendor', data.request_id || data.vendor_id, { kind });
}

// ---------- Payment gate ----------

function gateCheck(ws, input, caller, callerType, silent) {
  const w = workspace(ws);
  const reasons = [];
  const vendor = findVendor(ws, input.vendor);
  const amount = input.amount ? Math.round(Number(input.amount)) : 0;
  let decision = 'ALLOW';
  const bump = (d) => { const order = { ALLOW: 0, HOLD: 1, BLOCK: 2 }; if (order[d] > order[decision]) decision = d; };

  if (!vendor) {
    bump('BLOCK'); reasons.push({ code: 'BLOCK_UNKNOWN_VENDOR', message: `No supplier "${input.vendor}" in the vendor master.` });
  } else {
    const acct = R.normAccount(input.account || vendor.bank_account);
    const routing = input.routing || vendor.bank_routing;
    const bad = knownBad(ws, acct, routing);
    if (bad.local) { bump('BLOCK'); reasons.push({ code: 'BLOCK_KNOWN_BAD_ACCOUNT', message: 'Account was blocked as fraudulent in this workspace.' }); }
    if (bad.network) { bump('BLOCK'); reasons.push({ code: 'BLOCK_NETWORK_BAD_ACCOUNT', message: `Account reported as fraudulent by ${bad.network} other PayeeLock customer(s).` }); }
    const emp = all('SELECT name, bank_account FROM employees WHERE workspace_id = ?', ws).filter(e => R.normAccount(e.bank_account) === acct);
    if (acct && emp.length) { bump('BLOCK'); reasons.push({ code: 'BLOCK_EMPLOYEE_ACCOUNT_MATCH', message: `Account matches employee ${emp.map(e => e.name).join(', ')}.` }); }
    const dup = all('SELECT legal_name, bank_account FROM vendors WHERE workspace_id = ? AND id != ?', ws, vendor.id).filter(v => v.bank_account && R.normAccount(v.bank_account) === acct);
    if (acct && dup.length) { bump('BLOCK'); reasons.push({ code: 'BLOCK_DUPLICATE_ACCOUNT', message: `Account is also on file for ${dup.map(d => d.legal_name).join(', ')}.` }); }

    const sig = G.worstSignal(ws, 'ACCOUNT', acct);
    if (sig) { if (sig.level !== 'MEDIUM') bump(sig.level === 'VERY_HIGH' ? 'BLOCK' : 'HOLD'); reasons.push({ code: `${sig.level === 'VERY_HIGH' ? 'BLOCK' : sig.level === 'HIGH' ? 'HOLD' : 'INFO'}_ACCOUNT_RISK_SIGNAL`, message: `${sig.source} rates this account ${sig.level.replace('_', ' ')} risk.` }); }
    const rep = G.accountInOpenReport(ws, acct);
    if (rep) { bump(rep.status === 'CONFIRMED' ? 'BLOCK' : 'HOLD'); reasons.push({ code: rep.status === 'CONFIRMED' ? 'BLOCK_ACCOUNT_IN_FRAUD_REPORT' : 'HOLD_ACCOUNT_IN_FRAUD_REPORT', message: `This account is in fraud report FR-${rep.id}.` }); }

    if (!acct) {
      bump('HOLD'); reasons.push({ code: 'HOLD_NO_VERIFIED_ACCOUNT', message: 'Supplier has no verified bank account yet.' });
    } else if (acct !== R.normAccount(vendor.bank_account)) {
      const pending = get("SELECT id, status FROM change_requests WHERE vendor_id = ? AND upper(replace(new_account,' ','')) = ? ORDER BY id DESC LIMIT 1", vendor.id, acct);
      if (pending && pending.status === 'HOLD') { bump('HOLD'); reasons.push({ code: 'HOLD_CHANGE_PENDING_VERIFICATION', message: `This account is in change request #${pending.id}, still on HOLD.` }); }
      else if (pending && ['BLOCKED', 'REJECTED'].includes(pending.status)) { bump('BLOCK'); reasons.push({ code: 'BLOCK_REJECTED_ACCOUNT', message: `This account was ${pending.status.toLowerCase()} in change request #${pending.id}.` }); }
      else { bump('BLOCK'); reasons.push({ code: 'BLOCK_ACCOUNT_NOT_ON_FILE', message: 'Account is not the verified account on file. Log a bank-change request first.' }); }
    } else {
      if (vendor.release_at && new Date(vendor.release_at) > new Date()) {
        bump('HOLD'); reasons.push({ code: 'HOLD_COOLING_OFF', message: `Newly approved account; cooling-off ends ${vendor.release_at}.` });
      }
      if (!vendor.first_payment_done && w.first_payment_cap > 0 && amount > w.first_payment_cap && vendor.bank_verified_at) {
        bump('HOLD'); reasons.push({ code: 'HOLD_FIRST_PAYMENT_CAP', message: `First payment to this account is capped at ₹${w.first_payment_cap.toLocaleString('en-IN')} by your policy until the supplier confirms receipt.` });
      }
      if (vendor.recheck_status === 'FAILED') { bump('HOLD'); reasons.push({ code: 'HOLD_RECHECK_FAILED', message: 'The last re-check of this account failed. Confirm it with the supplier before paying.' }); }
      else if (w.hold_overdue_recheck && G.recheckDue(w, vendor)) { bump('HOLD'); reasons.push({ code: 'HOLD_RECHECK_DUE', message: `This account has not been re-checked in ${w.recheck_days} days (your policy).` }); }
      const openChange = get("SELECT id FROM change_requests WHERE vendor_id = ? AND status = 'HOLD' LIMIT 1", vendor.id);
      if (openChange) reasons.push({ code: 'INFO_CHANGE_PENDING', message: `A bank-change request (#${openChange.id}) is pending; this payment uses the existing verified account.` });
    }
    if (['CANCELLED', 'SUSPENDED'].includes((vendor.gst_status || '').toUpperCase())) {
      bump('HOLD'); reasons.push({ code: 'HOLD_GSTIN_INACTIVE', message: `GST status recorded as ${vendor.gst_status}.` });
    }
    if ((w.country || 'IN') === 'AU' && vendor.country === 'AU' && !R.abnValid(vendor.abn) && amount > 75) {
      bump('HOLD'); reasons.push({ code: 'HOLD_NO_ABN_WITHHOLD_47', message: 'No valid ABN quoted: withhold 47% and pay it to the ATO, or get the ABN first.' });
    }
    const tax = C.treatyStatus(ws, vendor, input.payment_date);
    if (tax.applies && !tax.ok) {
      bump('HOLD');
      const what = [...tax.missing.map(m => `${m.type} missing`), ...tax.expired.map(e => `${e.type} expired ${e.valid_to}`)].join(', ');
      reasons.push({ code: 'HOLD_TAX_RESIDENCY_DOCS', message: `Foreign supplier: ${what} on the payment date ${tax.payment_date}. ${tax.default_note}` });
    }
    if (tax.applies && tax.deadlines.length) reasons.push({ code: 'INFO_WHT_DEADLINE', message: tax.deadlines.map(d => `${d.what} by ${d.due}`).join('; ') });
  }
  // A payment started by an AI agent to a new or changed payee needs a person's approval for that payee and amount.
  const agent = String(input.agent_id || '').trim().slice(0, 80) || null;
  if (agent && vendor && decision === 'ALLOW') {
    const a = G.agentCheck(ws, vendor, input.account || vendor.bank_account, amount, input);
    if (a.why) { bump('HOLD'); reasons.push({ code: 'HOLD_AGENT_NEEDS_HUMAN_APPROVAL', message: a.why }); }
    else if (a.approval) {
      if (!silent) G.useApproval(ws, a.approval, input.payment_reference, amount, caller);
      reasons.push({ code: 'INFO_AGENT_APPROVED_BY_PERSON', message: `${a.approval.signed_by} approved agent "${agent}" for this payee, up to ₹${a.approval.max_amount.toLocaleString('en-IN')}.` });
    }
  }
  if (decision === 'ALLOW' && !reasons.some(r => !r.code.startsWith('INFO'))) reasons.unshift({ code: 'ALLOW_VERIFIED', message: 'Paying the verified account on file; no holds apply.' });
  if (!silent) run('INSERT INTO gate_checks (workspace_id, vendor_id, account, amount, decision, reasons, caller, at, agent_id) VALUES (?,?,?,?,?,?,?,?,?)',
    ws, vendor ? vendor.id : null, mask(input.account || (vendor && vendor.bank_account)), amount, decision, JSON.stringify(reasons.map(r => r.code)), caller, now(), agent);
  if (!silent) audit(ws, caller, callerType, 'gate.checked', 'vendor', vendor ? vendor.id : null, { decision, reasons: reasons.map(r => r.code), amount, ...(agent ? { agent } : {}) });
  return { decision, reasons, vendor: vendor ? { id: vendor.id, legal_name: vendor.legal_name } : null, amount };
}

function screenRows(ws, rows, caller, callerType) {
  return rows.map((row, i) => {
    const res = gateCheck(ws, { vendor: row.vendor, account: row.account, routing: row.routing, amount: row.amount, payment_date: row.payment_date, agent_id: row.agent_id, payment_reference: row.reference }, caller, callerType);
    return { row: i + 1, ...row, decision: res.decision, reasons: res.reasons };
  });
}

// ---------- Reporting ----------

function pendingRisks(ws, days) {
  const held = all(`SELECT cr.*, v.legal_name FROM change_requests cr JOIN vendors v ON v.id = cr.vendor_id
                    WHERE cr.workspace_id = ? AND cr.status = 'HOLD' ORDER BY cr.created_at`, ws).map(r => {
    const full = getRequest(ws, r.id);
    return { id: r.id, supplier: r.legal_name, risk: r.risk, age_hours: Math.round((Date.now() - new Date(r.created_at)) / 3600000),
      flags: full.flags.map(f => f.code), waiting_for: full.missing.map(m => m.code), source: r.source };
  });
  const horizon = new Date(Date.now() + (days || 7) * 86400000).toISOString().slice(0, 10);
  const atRisk = all(`SELECT i.*, v.legal_name, v.bank_status, v.release_at FROM invoices i JOIN vendors v ON v.id = i.vendor_id
                      WHERE i.workspace_id = ? AND i.status = 'OPEN' AND (i.due_date IS NULL OR i.due_date <= ?)`, ws, horizon)
    .map(i => ({ invoice: i.number, supplier: i.legal_name, amount: i.amount, due_date: i.due_date, gate: gateCheck(ws, { vendor: i.vendor_id, amount: i.amount }, 'system:digest', 'system', true).decision }))
    .filter(i => i.gate !== 'ALLOW');
  const since = new Date(Date.now() - 7 * 86400000).toISOString();
  const blocked7d = get("SELECT count(*) AS c FROM change_requests WHERE workspace_id = ? AND status = 'BLOCKED' AND decided_at >= ?", ws, since).c;
  const contactChanges7d = get("SELECT count(*) AS c FROM audit WHERE workspace_id = ? AND action = 'vendor.contact_changed' AND at >= ?", ws, since).c;
  const approved7d = all("SELECT cr.id, cr.decided_at, cr.created_at FROM change_requests cr WHERE workspace_id = ? AND status = 'APPROVED' AND decided_at >= ?", ws, since);
  const withOOB = approved7d.filter(r => get("SELECT 1 FROM callbacks WHERE request_id = ? AND outcome = 'CONFIRMED' UNION SELECT 1 FROM confirm_links WHERE request_id = ? AND response = 'CONFIRMED'", r.id, r.id));
  const w = workspace(ws);
  const invoiceDeadlines = all(`SELECT i.*, v.legal_name FROM invoices i JOIN vendors v ON v.id = i.vendor_id WHERE i.workspace_id = ? AND i.status = 'OPEN'`, ws)
    .flatMap(i => C.invoiceFlags(i, vendorById(ws, i.vendor_id), w.country || 'IN').filter(f => f.severity !== 'info').map(f => ({ invoice: i.number, supplier: i.legal_name, amount: i.amount, code: f.code, due: f.due, message: f.message })));
  const taxDocsExpiring = C.expiringDocs(ws, 60).map(d => ({ supplier: d.legal_name, doc_type: d.doc_type, valid_to: d.valid_to, expired: d.valid_to < new Date().toISOString().slice(0, 10) }));
  const pendingContactChanges = get("SELECT count(*) AS c FROM contact_changes WHERE workspace_id = ? AND status = 'PENDING'", ws).c;
  return {
    held_changes: held, payments_at_risk: atRisk, blocked_last_7_days: blocked7d, contact_detail_changes_last_7_days: contactChanges7d,
    invoice_deadlines: invoiceDeadlines, tax_documents_expiring_60d: taxDocsExpiring, pending_contact_changes: pendingContactChanges,
    supplier_review_findings: G.reviewSuppliers(ws).length, open_fraud_reports: get("SELECT count(*) AS c FROM incidents WHERE workspace_id = ? AND status = 'OPEN'", ws).c,
    open_blocklist_disputes: get("SELECT count(*) AS c FROM network_disputes WHERE workspace_id = ? AND status = 'OPEN'", ws).c,
    north_star: { approved_last_7_days: approved7d.length, approved_with_logged_out_of_band_confirmation: withOOB.length },
  };
}

module.exports = {
  RuleError, workspace, vendorById, findVendor, listVendors, registerVendor, updateVendor, createChangeRequest,
  updateRequest, getRequest, recompute, recordNameLookup, recordCrossBorderCheck, sendChase, chaseByToken, answerChase, MAX_CHASES, needsSecondApproval, amountAtStake, logCallback, createConfirmLink, confirmLinkInfo, respondConfirmLink,
  approve, reject, markFirstPayment, decideContactChange, earlyRelease, addNote, gateCheck, screenRows, pendingRisks, mask, APPROVER_ROLES,
};
