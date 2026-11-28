// Outside services: bank name check, GST lookup, email, webhooks, scheduled jobs.
// None of these are AI. Each runs in a clearly labelled DEMO mode until real keys are set.
const crypto = require('crypto');
const { all, get, run, now, audit } = require('./db');
const R = require('./rules');

const FREE_CHECKS_PER_MONTH = 10;
const PRICE_PER_CHECK_INR = 10;

// ---------- Bank account name check (penny-less / penny-drop) ----------
// Live: Cashfree Bank Account Verification (set CASHFREE_CLIENT_ID, CASHFREE_CLIENT_SECRET, optional CASHFREE_BAV_URL).
// Check the request/response format against Cashfree's current docs before going live.
async function bankNameCheck(account, ifsc, expectedName) {
  if (process.env.CASHFREE_CLIENT_ID && process.env.CASHFREE_CLIENT_SECRET) {
    const url = process.env.CASHFREE_BAV_URL || 'https://api.cashfree.com/verification/bank-account/sync';
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-client-id': process.env.CASHFREE_CLIENT_ID, 'x-client-secret': process.env.CASHFREE_CLIENT_SECRET },
      body: JSON.stringify({ bank_account: account, ifsc, name: expectedName }),
    });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`Name-check provider error ${res.status}`);
    const nameAtBank = j.name_at_bank || j.nameAtBank || j.data?.name_at_bank || null;
    return { provider: 'cashfree', simulated: false, account_exists: (j.account_status || j.status || '').toUpperCase() !== 'INVALID', name_at_bank: nameAtBank };
  }
  return null; // caller supplies simulation
}

function classifyName(nameAtBank, legalName, tradeName) {
  if (!nameAtBank) return 'UNAVAILABLE';
  const sim = Math.max(R.nameSimilarity(nameAtBank, legalName), R.nameSimilarity(nameAtBank, tradeName || ''));
  if (R.normName(nameAtBank) === R.normName(legalName) || sim >= 0.99) return 'MATCH';
  if (sim >= 0.5) return 'CLOSE_MATCH';
  return 'MISMATCH';
}

function creditsThisMonth(ws) {
  const start = new Date(); start.setUTCDate(1); start.setUTCHours(0, 0, 0, 0);
  const used = get('SELECT count(*) AS c FROM name_checks WHERE workspace_id = ? AND at >= ?', ws, start.toISOString()).c;
  return { used, free: FREE_CHECKS_PER_MONTH, billable: Math.max(0, used - FREE_CHECKS_PER_MONTH), price_inr: PRICE_PER_CHECK_INR };
}

async function runNameCheck(ws, request, vendor, actor, actorType) {
  let r = await bankNameCheck(request.new_account, request.new_routing, vendor.legal_name);
  if (!r) {
    // DEMO MODE: simulate the bank returning the holder name stated in the request.
    r = { provider: 'demo', simulated: true, account_exists: true, name_at_bank: request.new_account_name || null };
  }
  const result = r.account_exists ? classifyName(r.name_at_bank, vendor.legal_name, vendor.trade_name) : 'MISMATCH';
  const credits = creditsThisMonth(ws);
  const billable = credits.used >= FREE_CHECKS_PER_MONTH ? 1 : 0;
  run('INSERT INTO name_checks (workspace_id, request_id, provider, simulated, result, name_returned, billable, price_inr, requested_by, at) VALUES (?,?,?,?,?,?,?,?,?,?)',
    ws, request.id, r.provider, r.simulated ? 1 : 0, result, r.name_at_bank, billable, billable ? PRICE_PER_CHECK_INR : 0, actor, now());
  run('UPDATE change_requests SET name_lookup = ?, name_lookup_name = ?, name_lookup_by = ?, updated_at = ? WHERE id = ?',
    result, r.name_at_bank, `${r.provider}${r.simulated ? ' (demo)' : ''} via ${actor}`, now(), request.id);
  audit(ws, actor, actorType, 'change.name_check_api', 'change_request', request.id, { provider: r.provider, simulated: r.simulated, result, billable: !!billable });
  return { result, name_at_bank: r.name_at_bank, provider: r.provider, simulated: r.simulated, billable: !!billable, credits: creditsThisMonth(ws) };
}

// ---------- GST public taxpayer search ----------
// Live: set GST_API_URL with {gstin} placeholder (e.g. a GSP's public search endpoint) and GST_API_KEY.
async function gstLookup(gstin, fallbackLegalName) {
  const g = (gstin || '').toUpperCase().trim();
  if (!R.gstinValid(g)) return { ok: false, simulated: false, status: 'INVALID', reason: 'Fails GSTIN format/checksum' };
  if (process.env.GST_API_URL) {
    const res = await fetch(process.env.GST_API_URL.replace('{gstin}', encodeURIComponent(g)), { headers: process.env.GST_API_KEY ? { authorization: `Bearer ${process.env.GST_API_KEY}`, 'x-api-key': process.env.GST_API_KEY } : {} });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`GST provider error ${res.status}`);
    const d = j.data || j.result || j;
    return { ok: true, simulated: false, status: String(d.sts || d.status || 'UNKNOWN').toUpperCase(), legal_name: d.lgnm || d.legal_name || null, trade_name: d.tradeNam || d.trade_name || null };
  }
  // DEMO MODE: a checksum-valid GSTIN is reported Active with the name on file.
  return { ok: true, simulated: true, status: 'ACTIVE', legal_name: fallbackLegalName, trade_name: null };
}

// ---------- Email ----------
let transporter = null;
function mailer() {
  if (!process.env.SMTP_URL) return null;
  if (!transporter) transporter = require('nodemailer').createTransport(process.env.SMTP_URL);
  return transporter;
}

async function sendEmail(ws, kind, to, subject, body) {
  const info = run('INSERT INTO outbox (workspace_id, kind, to_addr, subject, body, status, created_at) VALUES (?,?,?,?,?,?,?)', ws, kind, to, subject, body, 'QUEUED', now());
  const id = Number(info.lastInsertRowid);
  const t = mailer();
  if (!t) { run("UPDATE outbox SET status = 'NOT_SENT', error = 'SMTP not configured: copy and send from your own mailbox' WHERE id = ?", id); return { id, sent: false }; }
  try {
    await t.sendMail({ from: process.env.MAIL_FROM || 'PayeeLock <no-reply@payeelock.app>', to, subject, text: body });
    run("UPDATE outbox SET status = 'SENT', sent_at = ? WHERE id = ?", now(), id);
    return { id, sent: true };
  } catch (e) {
    run("UPDATE outbox SET status = 'FAILED', error = ? WHERE id = ?", String(e.message).slice(0, 300), id);
    return { id, sent: false };
  }
}

// ---------- Webhooks (for platforms such as Volopay) ----------
function emitWebhook(ws, event, payload) {
  const w = get('SELECT webhook_url, webhook_secret FROM workspaces WHERE id = ?', ws);
  if (!w || !w.webhook_url) return;
  const body = JSON.stringify({ event, at: now(), data: payload });
  const sig = crypto.createHmac('sha256', w.webhook_secret || '').update(body).digest('hex');
  fetch(w.webhook_url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-payeelock-event': event, 'x-payeelock-signature': `sha256=${sig}` }, body, signal: AbortSignal.timeout(5000) })
    .then(r => run('INSERT INTO webhook_deliveries (workspace_id, event, url, status, payload, at) VALUES (?,?,?,?,?,?)', ws, event, w.webhook_url, r.status, body, now()))
    .catch(e => run('INSERT INTO webhook_deliveries (workspace_id, event, url, error, payload, at) VALUES (?,?,?,?,?,?)', ws, event, w.webhook_url, String(e.message).slice(0, 200), body, now()));
}

module.exports = { runNameCheck, gstLookup, sendEmail, emitWebhook, creditsThisMonth, classifyName, FREE_CHECKS_PER_MONTH, PRICE_PER_CHECK_INR };
