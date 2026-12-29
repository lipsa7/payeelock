// Safeguards added on top of the core hold-and-verify flow. Fixed rules only, no AI:
//  1. deepfake-resistant confirmation (supplier passcode, challenge questions)
//  2. contact-detail change control (old contact + second channel + cooling-off)
//  3. outside risk signals about accounts and phone numbers
//  4. governance for the shared blocklist (evidence threshold, expiry, disputes)
//  5. fraud reports and the money-recall playbook
//  6. scheduled supplier-master review
//  7. human approvals for payments started by AI agents
//  8. control results (metrics) and compliance packs
const crypto = require('crypto');
const { all, get, run, now, audit } = require('./db');
const R = require('./rules');

class RuleError extends Error {}
const APPROVER_ROLES = new Set(['approver', 'admin', 'ca']);
const HOUR = 3600000, DAY = 86400000;
const ahead = (ms) => new Date(Date.now() + ms).toISOString();
const vendorIn = (ws, id) => get('SELECT * FROM vendors WHERE id = ? AND workspace_id = ?', Number(id), ws);
const wsRow = (ws) => get('SELECT * FROM workspaces WHERE id = ?', ws);
function needApprover(user, what) { if (!APPROVER_ROLES.has(user.role)) throw new RuleError(`Only an approver can ${what}.`); }
function needReason(reason) { if (!reason || String(reason).trim().length < 10) throw new RuleError('Give a reason (at least 10 characters); it goes in the audit log.'); return String(reason).trim().slice(0, 1000); }
const maskAcct = (a) => { const n = R.normAccount(a); return n.length <= 4 ? n : `••••${n.slice(-4)}`; };

// Dates typed in the browser carry no time zone; the app shows Indian time, so read them as Indian time.
function toIso(s) {
  if (!s) return null;
  let v = String(s).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) v += 'T00:00';
  if (/T\d{2}:\d{2}(:\d{2})?$/.test(v)) v += '+05:30';
  const d = new Date(v);
  if (isNaN(d)) throw new RuleError(`"${s}" is not a valid date.`);
  return d.toISOString();
}

// ---------- 1. Supplier passcode and challenge questions ----------
const normCode = (c) => String(c || '').trim().toLowerCase().replace(/\s+/g, ' ');
const hashCode = (c, salt) => crypto.scryptSync(normCode(c), salt, 32).toString('hex');

function setPasscode(ws, vendorId, code, user) {
  const v = vendorIn(ws, vendorId);
  if (!v) throw new RuleError('Supplier not found');
  needApprover(user, 'set a supplier passcode');
  if (normCode(code).length < 8) throw new RuleError('Use a passcode of at least 8 characters.');
  // Nobody may swap the passcode while the change it protects against is being checked.
  if (get("SELECT 1 AS x FROM change_requests WHERE vendor_id = ? AND status = 'HOLD'", v.id)) throw new RuleError('A bank change is on hold for this supplier. Decide it before setting or replacing the passcode.');
  if (get("SELECT 1 AS x FROM contact_changes WHERE vendor_id = ? AND status = 'PENDING'", v.id)) throw new RuleError('A contact change is pending for this supplier. Decide it before setting or replacing the passcode.');
  const salt = crypto.randomBytes(12).toString('hex');
  run('UPDATE vendors SET passcode_hash = ?, passcode_salt = ?, passcode_set_at = ?, passcode_set_by = ? WHERE id = ?', hashCode(code, salt), salt, now(), user.email, v.id);
  audit(ws, user.email, 'user', v.passcode_hash ? 'vendor.passcode_replaced' : 'vendor.passcode_set', 'vendor', v.id, {});
}
function passcodeOk(vendor, code) {
  if (!vendor.passcode_hash || !code) return false;
  return crypto.timingSafeEqual(Buffer.from(hashCode(code, vendor.passcode_salt), 'hex'), Buffer.from(vendor.passcode_hash, 'hex'));
}

const OPEN_QUESTIONS = [
  'What did you last deliver or do for us, and who on our side received it?',
  'Who at our company do you normally deal with, and about what?',
  'How do our orders normally reach you, and who sends them?',
  'What was the last problem or query between us, and how was it settled?',
];
// Asked in the caller's own words during a callback. Answers come from records, not from the suspicious message.
function challengeQuestions(vendor, request) {
  const q = [];
  const inv = get("SELECT * FROM invoices WHERE vendor_id = ? ORDER BY COALESCE(invoice_date, due_date) DESC, id DESC LIMIT 1", vendor.id);
  if (inv) q.push({ code: 'INVOICE', question: 'Which invoice did you last send us, and for how much?', expected: `${inv.number}, ₹${Number(inv.amount).toLocaleString('en-IN')}` });
  if (vendor.bank_account) q.push({ code: 'ACCOUNT', question: 'What are the last 4 digits of the account we pay you on today?', expected: R.normAccount(vendor.bank_account).slice(-4) });
  for (let i = 0; q.length < 3; i++) { const n = (request.id + i) % OPEN_QUESTIONS.length; q.push({ code: `OPEN_${n}`, question: OPEN_QUESTIONS[n], expected: 'Check with the colleague who works with this supplier' }); }
  return q;
}
function readChallenges(vendor, request, answers) {
  return challengeQuestions(vendor, request).map(q => ({ code: q.code, question: q.question, result: ['correct', 'wrong'].includes(answers && answers[q.code]) ? answers[q.code] : 'not_asked' }));
}

// ---------- 2. Contact-detail change control ----------
function contactUsable(vendor, channel) {
  const until = channel === 'email' ? vendor.email_usable_at : vendor.phone_usable_at;
  return { ok: !until || new Date(until) <= new Date(), until };
}
function assertContactUsable(vendor, channel) {
  const u = contactUsable(vendor, channel);
  if (!u.ok) throw new RuleError(`The ${channel === 'email' ? 'email' : 'phone number'} on file was changed recently and is in cooling-off until ${u.until}. It cannot be used to confirm a bank change yet.`);
}
const CONTACT_CHANNELS = ['phone', 'email', 'in_person', 'signed_document'];
function contactChecks(changeId) { return all('SELECT * FROM contact_checks WHERE change_id = ? ORDER BY id', changeId); }
function contactReadiness(change, vendor) {
  const checks = contactChecks(change.id);
  const ok = new Set(checks.filter(c => c.outcome === 'CONFIRMED').map(c => c.channel));
  const old = [vendor.contact_phone && 'phone', vendor.contact_email && 'email'].filter(Boolean);
  const missing = [];
  if (!old.length) {
    if (!ok.size) missing.push('No contact was on file before, so confirm in person or with a signed document.');
  } else if (old.some(c => ok.has(c))) {
    if (ok.size < 2) missing.push('Confirm through a second, different channel as well.');
  } else {
    const allDead = old.every(c => checks.some(x => x.channel === c && x.outcome === 'NO_ANSWER'));
    if (!allDead) missing.push(`Confirm through an OLD contact already on file (${old.map(c => c === 'phone' ? vendor.contact_phone : vendor.contact_email).join(' or ')}).`);
    else if (!(ok.has('in_person') && ok.has('signed_document'))) missing.push('No old contact answered. Confirm both in person and with a signed document.');
  }
  return { checks, missing, ready: !missing.length };
}
function logContactCheck(ws, changeId, data, user) {
  const c = get("SELECT * FROM contact_changes WHERE id = ? AND workspace_id = ? AND status = 'PENDING'", Number(changeId), ws);
  if (!c) throw new RuleError('No pending contact change');
  const v = vendorIn(ws, c.vendor_id);
  if (!CONTACT_CHANNELS.includes(data.channel)) throw new RuleError('Invalid channel');
  if (!['CONFIRMED', 'DENIED', 'NO_ANSWER'].includes(data.outcome)) throw new RuleError('Invalid outcome');
  const used = data.channel === 'phone' ? v.contact_phone : data.channel === 'email' ? v.contact_email : data.channel.replace('_', ' ');
  if (!used) throw new RuleError(`No ${data.channel} was on file before this change.`);
  if (data.outcome === 'CONFIRMED') {
    if (['phone', 'email'].includes(data.channel)) {
      assertContactUsable(v, data.channel);
      if (data.started_by !== 'us') throw new RuleError('This only counts if your team started the contact, using the old details on file.');
    }
    if (data.channel === 'phone' && v.passcode_hash && !passcodeOk(v, data.passcode)) {
      if (contactChecks(c.id).filter(x => x.outcome === 'PASSCODE_FAILED').length >= 3) throw new RuleError('Three wrong passcodes already. Reject this change.');
      run('INSERT INTO contact_checks (change_id, channel, contact_used, outcome, spoke_to, logged_by, at) VALUES (?,?,?,?,?,?,?)', c.id, data.channel, used, 'PASSCODE_FAILED', data.spoke_to || null, user.email, now());
      audit(ws, user.email, 'user', 'vendor.contact_check_failed', 'vendor', v.id, { change: c.id, why: 'wrong passcode' });
      throw new RuleError('The supplier passcode was wrong or missing, so this call does not count.');
    }
  }
  run('INSERT INTO contact_checks (change_id, channel, contact_used, outcome, spoke_to, logged_by, at) VALUES (?,?,?,?,?,?,?)', c.id, data.channel, used, data.outcome, data.spoke_to || null, user.email, now());
  audit(ws, user.email, 'user', 'vendor.contact_check_logged', 'vendor', v.id, { change: c.id, channel: data.channel, outcome: data.outcome });
  if (data.outcome === 'DENIED') {
    run("UPDATE contact_changes SET status = 'REJECTED', decided_by = ?, decided_at = ? WHERE id = ?", user.email, now(), c.id);
    audit(ws, user.email, 'user', 'vendor.contact_change_denied_by_supplier', 'vendor', v.id, { change: c.id });
  }
}

// ---------- 3. Outside risk signals ----------
const SIGNAL_SOURCES = ['I4C Suspect Registry (via bank)', 'DoT Financial Fraud Risk Indicator (via bank)', 'AFCX (via member)', 'Mastercard risk score (via bank)', 'Your bank', 'Police notice', 'Other'];
const SIGNAL_LEVELS = ['MEDIUM', 'HIGH', 'VERY_HIGH'];
const phoneKey = (p) => String(p || '').replace(/[^0-9]/g, '').slice(-10);
function signalHash(kind, value) {
  if (kind === 'ACCOUNT') return R.accountHash(value);
  return crypto.createHash('sha256').update(`${process.env.NETWORK_SALT || 'payeelock-network-v1'}|phone|${phoneKey(value)}`).digest('hex');
}
function recomputeOpen(ws) { const S = require('./service'); for (const r of all("SELECT id FROM change_requests WHERE workspace_id = ? AND status = 'HOLD'", ws)) S.recompute(r.id); }
function addSignal(ws, d, actor, actorType) {
  const kind = String(d.kind || '').toUpperCase(), level = String(d.level || '').toUpperCase().replace(/ /g, '_');
  if (!['ACCOUNT', 'PHONE'].includes(kind)) throw new RuleError('kind must be ACCOUNT or PHONE');
  if (!SIGNAL_LEVELS.includes(level)) throw new RuleError('level must be MEDIUM, HIGH or VERY_HIGH');
  if (!String(d.source || '').trim()) throw new RuleError('source is required');
  const clean = kind === 'ACCOUNT' ? R.normAccount(d.value) : phoneKey(d.value);
  if (clean.length < 6) throw new RuleError('Enter the full account or phone number.');
  const days = Math.min(730, Math.max(1, Math.round(Number(d.valid_days) || 180)));
  const info = run('INSERT INTO risk_signals (workspace_id, kind, hash, masked, level, source, reference, expires_at, added_by, at) VALUES (?,?,?,?,?,?,?,?,?,?)',
    ws, kind, signalHash(kind, d.value), `••••${clean.slice(-4)}`, level, String(d.source).trim().slice(0, 120), d.reference ? String(d.reference).slice(0, 200) : null, ahead(days * DAY), actor, now());
  const id = Number(info.lastInsertRowid);
  audit(ws, actor, actorType, 'signal.added', 'signal', id, { kind, level, source: d.source, valid_days: days });
  recomputeOpen(ws);
  return id;
}
function removeSignal(ws, id, user, reason) {
  needApprover(user, 'remove a risk signal');
  const s = get('SELECT * FROM risk_signals WHERE id = ? AND workspace_id = ? AND removed_at IS NULL', Number(id), ws);
  if (!s) throw new RuleError('Signal not found');
  if (s.added_by === user.email) throw new RuleError('Segregation of duties: a different person must remove a signal you added.');
  const why = needReason(reason);
  run('UPDATE risk_signals SET removed_at = ?, removed_by = ?, removed_reason = ? WHERE id = ?', now(), user.email, why, s.id);
  audit(ws, user.email, 'user', 'signal.removed', 'signal', s.id, { reason: why });
  recomputeOpen(ws);
}
function worstSignal(ws, kind, value) {
  if (!value) return null;
  const rows = all('SELECT * FROM risk_signals WHERE workspace_id = ? AND kind = ? AND hash = ? AND removed_at IS NULL AND expires_at > ?', ws, kind, signalHash(kind, value), now());
  return rows.sort((a, b) => SIGNAL_LEVELS.indexOf(b.level) - SIGNAL_LEVELS.indexOf(a.level))[0] || null;
}

// ---------- 4. Shared blocklist governance ----------
const BLOCKLIST_DAYS = 365;
const ACTIVE = "status = 'ACTIVE' AND expires_at > ?";
function networkReports(hash, exceptWs) {
  return exceptWs ? get(`SELECT count(*) AS c FROM network_bad_accounts WHERE hash = ? AND workspace_id != ? AND ${ACTIVE}`, hash, exceptWs, now()).c
    : get(`SELECT count(*) AS c FROM network_bad_accounts WHERE hash = ? AND ${ACTIVE}`, hash, now()).c;
}
// Entry threshold: the real supplier denied the change, or an approver blocked it with a written reason AND a high or critical flag.
function shareBasis(request, actor, actorType, reason, role) {
  if (actorType === 'supplier') return 'SUPPLIER_DENIED';
  if (get("SELECT 1 AS x FROM callbacks WHERE request_id = ? AND outcome = 'DENIED'", request.id)) return 'SUPPLIER_DENIED';
  if (APPROVER_ROLES.has(role) && String(reason || '').trim().length >= 10 && ['high', 'critical'].includes(request.risk)) return 'APPROVER_EVIDENCE';
  return null;
}
function shareBlocked(ws, request, actor, basis, reason) {
  run(`INSERT INTO network_bad_accounts (hash, workspace_id, created_at, status, expires_at, added_by, basis, reason, request_id, masked) VALUES (?,?,?,'ACTIVE',?,?,?,?,?,?)
       ON CONFLICT(hash, workspace_id) DO UPDATE SET status = 'ACTIVE', expires_at = excluded.expires_at, added_by = excluded.added_by, basis = excluded.basis, reason = excluded.reason, request_id = excluded.request_id`,
    R.accountHash(request.new_account), ws, now(), ahead(BLOCKLIST_DAYS * DAY), actor, basis, reason || null, request.id, maskAcct(request.new_account));
}
function decideEntry(ws, hash, user, action, reason) {
  needApprover(user, 'review a shared blocklist entry');
  const e = get('SELECT * FROM network_bad_accounts WHERE hash = ? AND workspace_id = ?', String(hash), ws);
  if (!e) throw new RuleError('Entry not found');
  const why = needReason(reason);
  if (action === 'renew') {
    if (e.status !== 'ACTIVE') throw new RuleError('This entry was withdrawn and cannot be renewed.');
    run('UPDATE network_bad_accounts SET expires_at = ? WHERE hash = ? AND workspace_id = ?', ahead(BLOCKLIST_DAYS * DAY), hash, ws);
  } else if (action === 'withdraw') {
    if (e.added_by === user.email) throw new RuleError('Segregation of duties: a different person must withdraw an entry you added.');
    run("UPDATE network_bad_accounts SET status = 'WITHDRAWN' WHERE hash = ? AND workspace_id = ?", hash, ws);
    for (const r of all("SELECT id, new_account FROM change_requests WHERE workspace_id = ? AND status = 'BLOCKED'", ws)) if (R.accountHash(r.new_account) === hash) run('UPDATE change_requests SET block_withdrawn = 1 WHERE id = ?', r.id);
    recomputeOpen(ws);
  } else throw new RuleError('Invalid action');
  audit(ws, user.email, 'user', `blocklist.${action === 'renew' ? 'renewed' : 'withdrawn'}`, 'change_request', e.request_id, { account: e.masked, reason: why });
}
// Public: an account owner asks for a correction. The block stays until the reporting company reviews it, so a fraudster cannot lift it by complaining.
function raiseDispute(account, email, reason) {
  const acct = R.normAccount(account);
  if (acct.length < 6) throw new RuleError('Enter the full account number.');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(email || '').trim())) throw new RuleError('Enter a valid contact email.');
  const why = needReason(reason), h = R.accountHash(acct);
  for (const e of all(`SELECT * FROM network_bad_accounts WHERE hash = ? AND ${ACTIVE}`, h, now())) {
    if (get("SELECT 1 AS x FROM network_disputes WHERE hash = ? AND workspace_id = ? AND status = 'OPEN'", h, e.workspace_id)) continue;
    const info = run('INSERT INTO network_disputes (hash, workspace_id, masked, contact_email, reason, created_at) VALUES (?,?,?,?,?,?)', h, e.workspace_id, maskAcct(acct), String(email).trim().slice(0, 200), why, now());
    audit(e.workspace_id, 'public:dispute', 'public', 'blocklist.disputed', 'dispute', Number(info.lastInsertRowid), { account: maskAcct(acct) });
  }
}
function decideDispute(ws, id, user, decision, reason) {
  needApprover(user, 'decide a dispute');
  const d = get("SELECT * FROM network_disputes WHERE id = ? AND workspace_id = ? AND status = 'OPEN'", Number(id), ws);
  if (!d) throw new RuleError('Dispute not found');
  const why = needReason(reason);
  if (!['uphold', 'correct'].includes(decision)) throw new RuleError('Invalid decision');
  const e = get('SELECT added_by FROM network_bad_accounts WHERE hash = ? AND workspace_id = ?', d.hash, ws);
  if (e && e.added_by === user.email) throw new RuleError('Segregation of duties: a different person must decide a dispute about an entry you added.');
  if (decision === 'correct') decideEntry(ws, d.hash, user, 'withdraw', why);
  run('UPDATE network_disputes SET status = ?, decided_by = ?, decided_at = ?, decision_reason = ? WHERE id = ?', decision === 'correct' ? 'CORRECTED' : 'UPHELD', user.email, now(), why, d.id);
  audit(ws, user.email, 'user', `dispute.${decision === 'correct' ? 'corrected' : 'upheld'}`, 'dispute', d.id, { reason: why });
}

// ---------- 5. Fraud reports and recall playbook ----------
const PLAYBOOKS = {
  IN: { name: 'India', steps: [['BANK_RECALL', 'Call your bank\'s fraud desk and send the recall request below'], ['REPORT_NATIONAL', 'Call 1930 or report on cybercrime.gov.in (the Citizen Financial Cyber Fraud Reporting and Management System)'], ['POLICE', 'File the police report and keep the complaint number']] },
  AU: { name: 'Australia', steps: [['BANK_RECALL', 'Call your bank\'s fraud desk and send the recall request below'], ['REPORT_NATIONAL', 'Ask your bank to raise it on the AFCX Fraud Reporting Exchange (only member institutions can)'], ['POLICE', 'File the police report and keep the reference']] },
  GB: { name: 'United Kingdom', steps: [['BANK_RECALL', 'Call your bank\'s fraud desk, ask for a recall from the receiving bank and send the request below'], ['REPORT_NATIONAL', 'Ask whether you are covered: mandatory reimbursement covers consumers, micro-enterprises and charities, not most businesses'], ['POLICE', 'File the police report and keep the reference']] },
  US: { name: 'United States', steps: [['BANK_RECALL', 'Call your bank\'s fraud desk and send the wire recall or ACH return request below'], ['REPORT_NATIONAL', 'Report to the FBI at ic3.gov'], ['POLICE', 'File the local police report and keep the reference']] },
  BR: { name: 'Brazil', steps: [['BANK_RECALL', 'Open the Pix dispute (Special Return Mechanism, MED) in your bank\'s app, or send the request below'], ['REPORT_NATIONAL', 'Ask your bank to confirm that it opened the value-recovery request'], ['POLICE', 'File the police report and keep the reference']] },
  OTHER: { name: 'Other country', steps: [['BANK_RECALL', 'Call your bank\'s fraud desk and send the recall request below'], ['REPORT_NATIONAL', 'Report to your national fraud or cybercrime service'], ['POLICE', 'File the police report and keep the reference']] },
};
const COMMON_STEPS = [['SUPPLIER_WARNED', 'Warn the real supplier on the contact already on file'], ['INSURER_TOLD', 'Tell your insurer, if you have cyber or crime cover, and check its notice period']];
function playbook(country) { const p = PLAYBOOKS[country] || PLAYBOOKS.OTHER; return { country: p.name, steps: [...p.steps, ...COMMON_STEPS].map(([code, text]) => ({ code, text })) }; }

function reportFraud(ws, d, actor, actorType) {
  const S = require('./service');
  let vendor = null;
  if (d.vendor) { vendor = S.findVendor(ws, d.vendor); if (!vendor) throw new RuleError(`No supplier matching "${d.vendor}"`); }
  const amount = Math.round(Number(d.amount) || 0);
  if (amount < 0) throw new RuleError('Amount cannot be negative.');
  const paid = d.money_sent === true || d.money_sent === '1';
  const paidAt = paid ? toIso(d.paid_at) : null, found = toIso(d.discovered_at) || now();
  if (paid && (!amount || !paidAt)) throw new RuleError('If money was sent, give the amount and when it was paid.');
  if (new Date(found) > new Date(Date.now() + 60000)) throw new RuleError('The discovery time is in the future.');
  if (paidAt && new Date(paidAt) > new Date(found)) throw new RuleError('The payment time must be before the discovery time.');
  if (!String(d.description || '').trim()) throw new RuleError('Describe what happened.');
  const who = d.anonymous === '1' ? 'anonymous' : actor;
  const country = PLAYBOOKS[String(d.country || '').toUpperCase()] ? String(d.country).toUpperCase() : (PLAYBOOKS[wsRow(ws).country] ? wsRow(ws).country : 'OTHER');
  const info = run(`INSERT INTO incidents (workspace_id, vendor_id, country, amount, account, bank_code, payment_reference, money_sent, paid_at, discovered_at, description, reported_by, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, ws, vendor ? vendor.id : null, country, amount, R.normAccount(d.account) || null, String(d.bank_code || '').toUpperCase().trim() || null, d.payment_reference || null, paid ? 1 : 0, paidAt, found, String(d.description).slice(0, 5000), who, now());
  const id = Number(info.lastInsertRowid);
  audit(ws, who, who === 'anonymous' ? 'user' : actorType, 'fraud.reported', 'incident', id, { money_sent: paid, amount });
  return incident(ws, id);
}
function incident(ws, id) {
  const i = get('SELECT i.*, v.legal_name FROM incidents i LEFT JOIN vendors v ON v.id = i.vendor_id WHERE i.id = ? AND i.workspace_id = ?', Number(id), ws);
  if (!i) throw new RuleError('Fraud report not found');
  const done = JSON.parse(i.steps);
  const pb = playbook(i.country);
  return { ...i, playbook_country: pb.country, steps: pb.steps.map(s => ({ ...s, ...(done[s.code] || {}) })), recall_letter: recallLetter(ws, i) };
}
function recallLetter(ws, i) {
  const f = (t) => (t ? new Date(t).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', dateStyle: 'medium', timeStyle: 'short' }) + ' IST' : '[fill in]');
  return `Subject: URGENT: suspected payment fraud, please recall and freeze funds

To the fraud team,

We believe the payment below was made because of fraud. Please recall it, ask the receiving bank to freeze the funds, and confirm the time you acted and your case number.

Paying company: ${wsRow(ws).name}
Amount: ₹${Number(i.amount).toLocaleString('en-IN')}
Paid at: ${f(i.paid_at)}
Payment reference: ${i.payment_reference || '[fill in]'}
Receiving account: ${i.account || '[fill in]'}
Receiving bank code: ${i.bank_code || '[fill in]'}
Supplier we meant to pay: ${i.legal_name || '[fill in]'}
Fraud discovered at: ${f(i.discovered_at)}

What happened: ${i.description}

PayeeLock report number: FR-${i.id}`;
}
function markStep(ws, id, code, note, user) {
  const i = incident(ws, id);
  if (i.status !== 'OPEN') throw new RuleError('This report is closed.');
  if (!i.steps.some(s => s.code === code)) throw new RuleError('Unknown step');
  const done = JSON.parse(get('SELECT steps FROM incidents WHERE id = ?', i.id).steps);
  if (done[code]) throw new RuleError('This step is already recorded.');
  done[code] = { done_at: now(), done_by: user.email, note: String(note || '').slice(0, 300) };
  run('UPDATE incidents SET steps = ?, recall_requested_at = COALESCE(recall_requested_at, ?) WHERE id = ?', JSON.stringify(done), code === 'BANK_RECALL' ? now() : null, i.id);
  audit(ws, user.email, 'user', 'fraud.step_done', 'incident', i.id, { step: code, note });
}
function closeIncident(ws, id, d, user) {
  needApprover(user, 'close a fraud report');
  const i = incident(ws, id);
  if (i.status !== 'OPEN') throw new RuleError('This report is closed.');
  if (!['CONFIRMED', 'FALSE_ALARM'].includes(d.outcome)) throw new RuleError('Choose an outcome.');
  const rec = Math.round(Number(d.amount_recovered) || 0);
  if (rec < 0 || rec > i.amount) throw new RuleError('The amount recovered must be between 0 and the amount paid.');
  const why = needReason(d.reason);
  run('UPDATE incidents SET status = ?, amount_recovered = ?, closed_by = ?, closed_at = ?, close_reason = ? WHERE id = ?', d.outcome, d.outcome === 'CONFIRMED' ? rec : 0, user.email, now(), why, i.id);
  audit(ws, user.email, 'user', 'fraud.closed', 'incident', i.id, { outcome: d.outcome, recovered: rec, reason: why });
}
function accountInOpenReport(ws, account) {
  const a = R.normAccount(account);
  return a ? get("SELECT id, status FROM incidents WHERE workspace_id = ? AND account = ? AND status != 'FALSE_ALARM' ORDER BY id DESC LIMIT 1", ws, a) : null;
}

// ---------- 6. Supplier-master review ----------
function lastActivity(v) {
  const d = [get('SELECT max(COALESCE(invoice_date, due_date)) AS d FROM invoices WHERE vendor_id = ?', v.id).d, v.created_at].filter(Boolean).map(x => new Date(x).getTime());
  return Math.max(...d);
}
function recheckDue(w, v) {
  if (!v.bank_account || !w.recheck_days) return false;
  const last = v.last_rechecked_at || v.bank_verified_at;
  return !last || Date.now() - new Date(last) > w.recheck_days * DAY;
}
function reviewSuppliers(ws) {
  const w = wsRow(ws), vs = all('SELECT * FROM vendors WHERE workspace_id = ? ORDER BY legal_name', ws), es = all('SELECT * FROM employees WHERE workspace_id = ?', ws);
  const out = [];
  const add = (v, code, severity, message) => out.push({ vendor_id: v.id, supplier: v.legal_name, code, severity, message });
  const share = (key, norm, code, label, severity) => {
    const m = new Map();
    for (const v of vs) { const k = norm(v[key]); if (k) m.set(k, [...(m.get(k) || []), v]); }
    for (const g of m.values()) if (g.length > 1) for (const v of g) add(v, code, severity, `Same ${label} as ${g.filter(x => x.id !== v.id).map(x => x.legal_name).join(', ')}.`);
  };
  const low = (s) => String(s || '').trim().toLowerCase();
  share('bank_account', R.normAccount, 'SHARED_ACCOUNT', 'bank account', 'high');
  share('contact_phone', phoneKey, 'SHARED_PHONE', 'phone number', 'medium');
  share('contact_email', low, 'SHARED_EMAIL', 'email address', 'medium');
  share('pan', low, 'SHARED_PAN', 'PAN', 'medium');
  for (const v of vs) {
    for (const e of es) {
      const m = [v.bank_account && R.normAccount(v.bank_account) === R.normAccount(e.bank_account) && 'bank account', phoneKey(v.contact_phone) && phoneKey(v.contact_phone) === phoneKey(e.phone) && 'phone number', low(v.contact_email) && low(v.contact_email) === low(e.email) && 'email address'].filter(Boolean);
      if (m.length) add(v, 'EMPLOYEE_LINK', 'high', `Same ${m.join(' and ')} as employee ${e.name}.`);
    }
    if (v.recheck_status === 'FAILED') add(v, 'RECHECK_FAILED', 'high', 'The last re-check of this account failed. Payments are on hold.');
    else if (recheckDue(w, v)) add(v, 'RECHECK_DUE', 'medium', `Account last checked ${String(v.last_rechecked_at || v.bank_verified_at || 'never').slice(0, 10)}; your policy is every ${w.recheck_days} days.`);
    if (v.bank_account && w.dormant_days && Date.now() - lastActivity(v) > w.dormant_days * DAY) add(v, 'DORMANT', 'medium', `No invoice in the last ${w.dormant_days} days. Re-check before paying again, or remove the supplier.`);
    const ph = worstSignal(ws, 'PHONE', v.contact_phone), ac = worstSignal(ws, 'ACCOUNT', v.bank_account);
    if (ph) add(v, 'PHONE_RISK_SIGNAL', ph.level === 'MEDIUM' ? 'medium' : 'high', `Phone on file is rated ${ph.level} risk by ${ph.source}.`);
    if (ac) add(v, 'ACCOUNT_RISK_SIGNAL', ac.level === 'MEDIUM' ? 'medium' : 'high', `Account on file is rated ${ac.level} risk by ${ac.source}.`);
    if (v.bank_account && !v.contact_phone && !v.contact_email) add(v, 'NO_CONTACT', 'medium', 'No contact on file, so a bank change could not be confirmed.');
  }
  return out.sort((a, b) => R.SEVERITY_RANK[b.severity] - R.SEVERITY_RANK[a.severity]);
}
function recordRecheck(ws, vendorId, result, reference, user) {
  const v = vendorIn(ws, vendorId);
  if (!v || !v.bank_account) throw new RuleError('Supplier has no verified account to re-check.');
  if (!['MATCH', 'MISMATCH'].includes(result)) throw new RuleError('Invalid result');
  if (result === 'MATCH' && v.recheck_status === 'FAILED') needApprover(user, 'clear a failed re-check');
  if (!String(reference || '').trim()) throw new RuleError('Say how it was checked, e.g. the bank look-up reference.');
  run('UPDATE vendors SET last_rechecked_at = ?, recheck_status = ? WHERE id = ?', now(), result === 'MATCH' ? 'OK' : 'FAILED', v.id);
  audit(ws, user.email, 'user', 'vendor.account_rechecked', 'vendor', v.id, { result, reference });
}
function addEmployee(ws, d, user) {
  needApprover(user, 'add employee records');
  if (!String(d.name || '').trim()) throw new RuleError('Name is required');
  run('INSERT INTO employees (workspace_id, name, bank_account, bank_routing, phone, email) VALUES (?,?,?,?,?,?)', ws, String(d.name).trim(), R.normAccount(d.bank_account) || null, null, d.phone || null, d.email || null);
  audit(ws, user.email, 'user', 'employee.added', null, null, { name: d.name });
  recomputeOpen(ws);
}

// ---------- 7. Human approval for payments started by AI agents ----------
function seal(w, m) {
  return crypto.createHmac('sha256', w.approval_secret).update([m.workspace_id, m.vendor_id, m.account_hash, m.max_amount, m.agent_id, m.expires_at, m.signed_by].join('|')).digest('hex');
}
function secretFor(ws) {
  let w = wsRow(ws);
  if (!w.approval_secret) { run('UPDATE workspaces SET approval_secret = ? WHERE id = ?', crypto.randomBytes(32).toString('hex'), ws); w = wsRow(ws); }
  return w;
}
function signAgentApproval(ws, d, user) {
  needApprover(user, 'approve an AI agent\'s payment');
  const v = vendorIn(ws, d.vendor_id);
  if (!v || !v.bank_account) throw new RuleError('Choose a supplier with a verified account.');
  const agent = String(d.agent_id || '').trim(), max = Math.round(Number(d.max_amount) || 0), hours = Math.min(720, Math.max(1, Math.round(Number(d.valid_hours) || 24)));
  if (!agent) throw new RuleError('Name the agent.');
  if (max <= 0) throw new RuleError('Set the largest amount the agent may pay.');
  const m = { workspace_id: ws, vendor_id: v.id, account_hash: R.accountHash(v.bank_account), max_amount: max, agent_id: agent, expires_at: ahead(hours * HOUR), signed_by: user.email };
  const info = run('INSERT INTO agent_approvals (workspace_id, vendor_id, account_hash, masked, max_amount, agent_id, expires_at, signed_by, signed_at, seal) VALUES (?,?,?,?,?,?,?,?,?,?)',
    ws, v.id, m.account_hash, maskAcct(v.bank_account), max, agent, m.expires_at, user.email, now(), seal(secretFor(ws), m));
  audit(ws, user.email, 'user', 'agent.payment_approved', 'vendor', v.id, { agent, max_amount: max, valid_hours: hours });
  return Number(info.lastInsertRowid);
}
function revokeAgentApproval(ws, id, user) {
  needApprover(user, 'revoke an agent approval');
  const r = run('UPDATE agent_approvals SET revoked_at = ? WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL AND used_at IS NULL', now(), Number(id), ws);
  if (!r.changes) throw new RuleError('Approval not found, already used or already revoked.');
  audit(ws, user.email, 'user', 'agent.approval_revoked', null, null, { approval: Number(id) });
}
// Returns a hold reason, or the approval that covers this payment. New or changed payee = no confirmed first payment yet.
function agentCheck(ws, vendor, account, amount, input) {
  if (vendor.first_payment_done) return { needed: false };
  const agent = String(input.agent_id).trim(), ref = String(input.payment_reference || '').trim();
  if (!ref || !amount) return { needed: true, why: 'An AI agent must send a payment_reference and an amount when paying a new or changed payee.' };
  const w = secretFor(ws), h = R.accountHash(account);
  const rows = all('SELECT * FROM agent_approvals WHERE workspace_id = ? AND vendor_id = ? AND account_hash = ? AND agent_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY id', ws, vendor.id, h, agent, now()).filter(m => m.seal === seal(w, m));
  const again = rows.find(m => m.used_at && m.used_reference === ref && m.used_amount === amount);
  if (again) return { needed: true, approval: again };
  const free = rows.find(m => !m.used_at && amount <= m.max_amount);
  if (free) return { needed: true, approval: free };
  return { needed: true, why: `AI agent "${agent}" needs a person's approval for this payee and amount. An approver can give it under Safeguards → AI agent payments.` };
}
function useApproval(ws, m, reference, amount, caller) {
  if (m.used_at) return;
  run('UPDATE agent_approvals SET used_at = ?, used_reference = ?, used_amount = ? WHERE id = ? AND used_at IS NULL', now(), String(reference).trim(), amount, m.id);
  audit(ws, caller, 'agent', 'agent.approval_used', 'vendor', m.vendor_id, { approval: m.id, agent: m.agent_id, reference, amount });
}

// ---------- 8. Control results and compliance ----------
const median = (a) => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const pct = (a, b) => (b ? Math.round(1000 * a / b) / 10 : null);
function results(wsIds) {
  const q = wsIds.map(() => '?').join(',') || 'NULL';
  const reqs = all(`SELECT * FROM change_requests WHERE workspace_id IN (${q})`, ...wsIds), inc = all(`SELECT * FROM incidents WHERE workspace_id IN (${q}) AND status != 'FALSE_ALARM'`, ...wsIds);
  const by = (s) => reqs.filter(r => r.status === s), appr = by('APPROVED'), blocked = by('BLOCKED'), rejected = by('REJECTED'), closed = appr.length + blocked.length + rejected.length;
  const oob = appr.filter(r => get("SELECT 1 AS x FROM callbacks WHERE request_id = ? AND outcome = 'CONFIRMED' UNION SELECT 1 FROM confirm_links WHERE request_id = ? AND response = 'CONFIRMED'", r.id, r.id)).length;
  const paid = inc.filter(i => i.money_sent), done = paid.filter(i => i.status === 'CONFIRMED');
  const hrs = (a, b) => (new Date(b) - new Date(a)) / HOUR, r1 = (x) => (x === null ? null : Math.round(x * 10) / 10);
  return {
    changes: reqs.length, closed, open: by('HOLD').length,
    coverage_pct: pct(oob, appr.length), hours_to_verify: r1(median(appr.map(r => hrs(r.created_at, r.decided_at)))),
    hold_precision_pct: pct(blocked.length, closed), legitimate_hold_pct: pct(appr.length, closed), stopped_pct: pct(blocked.length + rejected.length, closed),
    catch_pct: pct(blocked.length, blocked.length + paid.length),
    recovery_pct: pct(done.reduce((s, i) => s + i.amount_recovered, 0), done.reduce((s, i) => s + i.amount, 0)),
    hours_to_recall: r1(median(paid.filter(i => i.recall_requested_at).map(i => hrs(i.discovered_at, i.recall_requested_at)))),
    detection_days: r1(median(paid.map(i => hrs(i.paid_at, i.discovered_at) / 24))),
  };
}
const MIN_COMPANIES = 5;
function publicBenchmark() {
  const ids = all('SELECT id FROM workspaces WHERE benchmark_opt_in = 1').map(w => w.id).filter(id => get("SELECT 1 AS x FROM change_requests WHERE workspace_id = ? AND status != 'HOLD'", id));
  return ids.length >= MIN_COMPANIES ? { ready: true, companies: ids.length, results: results(ids) } : { ready: false, companies: ids.length, needed: MIN_COMPANIES };
}
const PACKS = {
  NACHA: { title: 'United States: Nacha fraud monitoring', who: 'Businesses that send ACH payments (non-consumer originators)', rule: 'Risk-based processes to spot payments that are unauthorised or made under "false pretenses", reviewed at least once a year. Phase 2, from 19 June 2026, removed the volume threshold.', source: 'https://www.nacha.org/rules/risk-management-topics-fraud-monitoring-phase-2' },
  EU_NAME: { title: 'European Union: account-name check', who: 'Payment providers, and the businesses that pay through them', rule: 'The Payment Services Regulation extends the IBAN and name check to credit transfers in all currencies, 27 months after it enters into force. Keep proof of each check and its result.', source: 'https://www.stibbe.com/publications-and-insights/what-changes-now-that-parliament-has-adopted-psd3-and-the-psr' },
  AU_SPF: { title: 'Australia: Scams Prevention Framework', who: 'Banks, telecoms and digital platforms. Other businesses may be asked for records by their bank', rule: 'Duties to prevent, detect, disrupt, report and respond to scams. The start date was moved from 31 March 2027 to 1 July 2027.', source: 'https://www.itnews.com.au/news/gov-delays-scam-prevention-framework-by-three-months-631224' },
};
function complianceData(ws) {
  const since = new Date(Date.now() - 365 * DAY).toISOString();
  const c = (sql, ...p) => get(sql, ...p).c;
  const rq = all('SELECT * FROM change_requests WHERE workspace_id = ? AND created_at >= ?', ws, since), n = (r) => rq.filter(x => x.name_lookup === r).length;
  return {
    from: since.slice(0, 10), to: now().slice(0, 10), changes: rq.length, blocked: rq.filter(r => r.status === 'BLOCKED').length, approved: rq.filter(r => r.status === 'APPROVED').length,
    gate_checks: c('SELECT count(*) AS c FROM gate_checks WHERE workspace_id = ? AND at >= ?', ws, since), gate_stopped: c("SELECT count(*) AS c FROM gate_checks WHERE workspace_id = ? AND at >= ? AND decision != 'ALLOW'", ws, since),
    reports: c('SELECT count(*) AS c FROM incidents WHERE workspace_id = ? AND created_at >= ?', ws, since), signals: c('SELECT count(*) AS c FROM risk_signals WHERE workspace_id = ? AND at >= ?', ws, since),
    names: { match: n('MATCH'), close: n('CLOSE_MATCH'), none: n('MISMATCH'), unavailable: n('UNAVAILABLE'), pending: n('PENDING'), not_done: n('NOT_DONE') },
    reviews: all('SELECT * FROM compliance_reviews WHERE workspace_id = ? ORDER BY id DESC', ws),
  };
}
function recordReview(ws, pack, notes, user) {
  needApprover(user, 'sign the annual review');
  if (!PACKS[pack]) throw new RuleError('Unknown pack');
  const why = needReason(notes);
  run('INSERT INTO compliance_reviews (workspace_id, pack, reviewed_by, at, next_due, notes) VALUES (?,?,?,?,?,?)', ws, pack, user.email, now(), ahead(365 * DAY), why);
  audit(ws, user.email, 'user', 'compliance.reviewed', null, null, { pack, notes: why });
}

module.exports = {
  RuleError, APPROVER_ROLES, toIso, setPasscode, passcodeOk, challengeQuestions, readChallenges, contactUsable, assertContactUsable, contactReadiness, logContactCheck,
  SIGNAL_SOURCES, SIGNAL_LEVELS, addSignal, removeSignal, worstSignal, networkReports, shareBasis, shareBlocked, decideEntry, raiseDispute, decideDispute,
  PLAYBOOKS, reportFraud, incident, markStep, closeIncident, accountInOpenReport, reviewSuppliers, recheckDue, recordRecheck, addEmployee,
  signAgentApproval, revokeAgentApproval, agentCheck, useApproval, results, publicBenchmark, PACKS, complianceData, recordReview, maskAcct,
};
