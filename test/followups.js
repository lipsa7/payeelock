// Tests the automatic follow-ups to a bank abroad, on its own temporary database.
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert');
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'payeelock-')); delete process.env.SMTP_URL;
const { get, run } = require('../src/db');
require('../src/seed').seed(true);
const S = require('../src/service'), J = require('../src/jobs');
(async () => {
  const v = S.findVendor(1, 'Shenzhen'), u = { email: 'priya@shaktiauto.in', role: 'clerk' };
  const id = S.createChangeRequest(1, v.id, { new_account: 'CN12345678', new_bank_country: 'CN', new_account_name: v.legal_name }, u.email, 'user', 'web').id;
  S.recordCrossBorderCheck(1, id, { code: 'PENDING', reference: 'R1', chase_email: 'checks@bank.example' }, u);
  const row = () => get('SELECT * FROM change_requests WHERE id = ?', id), later = () => run('UPDATE change_requests SET chase_last_at = ? WHERE id = ?', new Date(Date.now() - 13 * 36e5).toISOString(), id);
  assert.equal(await J.chasePending(), 0, 'not before 12 hours');
  later(); assert.equal(await J.chasePending(), 1); assert.equal(await J.chasePending(), 0, 'waits again after asking'); assert.equal(row().chase_count, 1);
  run('UPDATE workspaces SET chase_hours = 0 WHERE id = 1'); later(); assert.equal(await J.chasePending(), 0, 'can be switched off'); run('UPDATE workspaces SET chase_hours = 12 WHERE id = 1');
  for (let i = 0; i < 20; i++) { later(); await J.chasePending(); }
  assert.equal(row().chase_count, S.MAX_CHASES, 'stops at the limit'); assert.equal(row().status, 'HOLD', 'still on hold');
  S.updateRequest(1, id, { new_account: 'CN99999999' }, u); assert.equal(row().chase_email, null, 'a changed account cancels the old question');
  console.log('AUTOMATIC FOLLOW-UPS PASSED'); process.exit(0);
})().catch(e => { console.error('FAILED:', e.message); process.exit(1); });
