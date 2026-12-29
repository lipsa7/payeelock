// Scheduled jobs (plain timers, no AI): weekly digest email, retention purge.
const { all, run, now, audit } = require('./db');
const S = require('./service');
const I = require('./integrations');
const G = require('./safeguards');

function digestText(ws) {
  const w = S.workspace(ws);
  const d = S.pendingRisks(ws, 7);
  const base = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '';
  const lines = [
    `PayeeLock weekly digest: ${w.name}`, '',
    `Bank changes on hold: ${d.held_changes.length}`,
    ...d.held_changes.map(h => `  #${h.id} ${h.supplier} (risk ${h.risk}, ${h.age_hours}h) waiting for: ${h.waiting_for.join(', ') || 'approval'}`),
    `Blocked as fraud (7 days): ${d.blocked_last_7_days}`,
    `Payments due in 7 days the gate would stop: ${d.payments_at_risk.length}`,
    ...d.payments_at_risk.map(p => `  ${p.invoice} ${p.supplier} Rs ${p.amount} due ${p.due_date}: ${p.gate}`),
    `Invoice deadlines (MSME 45-day, GST 180-day): ${d.invoice_deadlines.length}`,
    ...d.invoice_deadlines.map(i => `  ${i.invoice} ${i.supplier}: ${i.message}`),
    `Tax-residency papers expiring within 60 days: ${d.tax_documents_expiring_60d.length}`,
    ...d.tax_documents_expiring_60d.map(t => `  ${t.supplier} ${t.doc_type} valid to ${t.valid_to}${t.expired ? ' (EXPIRED)' : ''}`),
    `Contact-detail changes waiting for a second person: ${d.pending_contact_changes}`,
    `Supplier review findings: ${d.supplier_review_findings}`,
    ...G.reviewSuppliers(ws).slice(0, 20).map(f => `  ${f.supplier}: ${f.message}`),
    `Open fraud reports: ${d.open_fraud_reports}`,
    `Blocklist disputes to review: ${d.open_blocklist_disputes}`,
    `Approved changes with logged supplier confirmation (7 days): ${d.north_star.approved_with_logged_out_of_band_confirmation} of ${d.north_star.approved_last_7_days}`,
    '', base ? `Open PayeeLock: ${base}/digest` : '',
  ];
  return lines.join('\n');
}

async function sendDigest(ws, actor) {
  const w = S.workspace(ws);
  if (!w.digest_email) throw new S.RuleError('Set a digest email in Policy first.');
  const r = await I.sendEmail(ws, 'digest', w.digest_email, `PayeeLock weekly digest: ${w.name}`, digestText(ws));
  run('UPDATE workspaces SET digest_last_sent = ? WHERE id = ?', now(), ws);
  audit(ws, actor || 'system:scheduler', actor ? 'user' : 'system', 'digest.sent', null, null, { to: w.digest_email, delivered: r.sent });
  return r;
}

function purgeRetention() {
  for (const w of all('SELECT id, retention_days FROM workspaces WHERE retention_days > 0')) {
    const cutoff = new Date(Date.now() - w.retention_days * 86400000).toISOString();
    const res = run(`UPDATE change_requests SET raw_email = '[original text purged under the retention policy; SHA-256 kept]'
      WHERE workspace_id = ? AND status != 'HOLD' AND raw_email IS NOT NULL AND raw_email NOT LIKE '[original text purged%' AND COALESCE(decided_at, created_at) < ?`, w.id, cutoff);
    if (res.changes) audit(w.id, 'system:retention', 'system', 'retention.purged', null, null, { requests: res.changes, older_than_days: w.retention_days });
  }
}

function reviewAll(before) {
  for (const w of all('SELECT id FROM workspaces WHERE last_supplier_review IS NULL OR last_supplier_review < ?', before)) {
    const f = G.reviewSuppliers(w.id);
    run('UPDATE workspaces SET last_supplier_review = ? WHERE id = ?', now(), w.id);
    audit(w.id, 'system:scheduler', 'system', 'suppliers.reviewed', null, null, { findings: f.length, high: f.filter(x => x.severity === 'high').length });
  }
}

// Ask the bank or provider again, every chase_hours, until it answers, the request closes or the limit is reached.
async function chasePending() {
  const rows = all(`SELECT cr.id, cr.workspace_id, cr.chase_last_at, w.chase_hours FROM change_requests cr JOIN workspaces w ON w.id = cr.workspace_id
    WHERE cr.status = 'HOLD' AND cr.name_lookup = 'PENDING' AND cr.chase_email IS NOT NULL AND cr.chase_answer IS NULL AND cr.chase_count < ? AND w.chase_hours > 0`, S.MAX_CHASES);
  let sent = 0;
  for (const r of rows) {
    if (Date.now() - new Date(r.chase_last_at) < r.chase_hours * 3600000) continue;
    try { await S.sendChase(r.workspace_id, r.id, 'system:scheduler', 'system'); sent++; } catch (e) { console.error('follow-up', e.message); }
  }
  return sent;
}

async function tick() {
  try {
    await chasePending();
    purgeRetention();
    const weekAgo = new Date(Date.now() - 7 * 86400000).toISOString();
    reviewAll(weekAgo);
    for (const w of all("SELECT id FROM workspaces WHERE digest_email IS NOT NULL AND digest_email != '' AND (digest_last_sent IS NULL OR digest_last_sent < ?)", weekAgo)) {
      await sendDigest(w.id).catch(e => console.error('digest', e.message));
    }
  } catch (e) { console.error('jobs', e); }
}

function start() { setTimeout(tick, 10000); setInterval(tick, 3600000); }

module.exports = { start, sendDigest, digestText, purgeRetention, reviewAll, chasePending };
