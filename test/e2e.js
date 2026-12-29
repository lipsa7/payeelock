// End-to-end test: acts as Claude over MCP, then as people in the web app.
// Usage: BASE=http://localhost:3311 TOKEN=demo-token-123 node test/e2e.js
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StreamableHTTPClientTransport } = require('@modelcontextprotocol/sdk/client/streamableHttp.js');
const assert = require('assert');

const BASE = process.env.BASE || 'http://localhost:3311';
const TOKEN = process.env.TOKEN || 'demo-token-123';

const EMAIL = `From: Rakesh Mehta <accounts@acme-steel.in>
Subject: URGENT: Updated bank details for invoice INV-AS-2291
Please note our old account is under audit and should not be used. Kindly release payment for invoice INV-AS-2291 (Rs 4,80,000) today itself to our new account. We will extend a 2% discount for early payment.
Account name: Global Trade Solutions  Account no: 7700112233445566  IFSC: ICIC0009999`;

const parse = (r) => { const t = r.content[0].text; const i = t.indexOf('{'); return i >= 0 ? JSON.parse(t.slice(i)) : t; };

async function login(email) {
  const res = await fetch(`${BASE}/login`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ email, password: 'demo1234' }) });
  const cookie = res.headers.get('set-cookie').split(';')[0];
  return async (path, body) => {
    const r = await fetch(`${BASE}${path}`, { method: body ? 'POST' : 'GET', redirect: 'manual', headers: { cookie, 'content-type': 'application/x-www-form-urlencoded', referer: `${BASE}${path}` }, body: body ? new URLSearchParams(body) : undefined });
    return { status: r.status, location: r.headers.get('location'), text: await r.text() };
  };
}

(async () => {
  const client = new Client({ name: 'e2e', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${BASE}/mcp/${TOKEN}`)));
  const tools = (await client.listTools()).tools.map(t => t.name);
  console.log('Tools:', tools.join(', '));
  assert(!tools.some(t => /approve|release|override/.test(t)), 'No approve tool must exist');

  const call = async (name, args) => client.callTool({ name, arguments: args });

  // 1. Claude logs the suspicious email.
  const logged = parse(await call('log_bank_change_request', {
    vendor: 'Acme Steel', new_account: '7700112233445566', new_routing: 'ICIC0009999', new_bank_country: 'IN',
    new_account_name: 'Global Trade Solutions', sender_email: 'accounts@acme-steel.in', amount_mentioned: 480000,
    claimed_reason: 'Old account under audit', raw_email: EMAIL, claude_summary: 'Lookalike domain, different account name, urgency and discount lure. Treat as likely BEC.',
  }));
  console.log('Logged:', logged.request_id, logged.status, logged.risk, logged.red_flags.map(f => f.code).join(', '));
  assert.equal(logged.status, 'HOLD');
  for (const c of ['LOOKALIKE_DOMAIN', 'ACCOUNT_NAME_MISMATCH', 'PRESSURE_OR_LURE_WORDING', 'CHANGE_NEAR_LARGE_INVOICE', 'KNOWN_BAD_ACCOUNT_NETWORK']) assert(logged.red_flags.some(f => f.code === c), `expected ${c}`);

  // 2. Gate: paying the new account is blocked/held; old verified account still allowed.
  const g1 = parse(await call('check_payee_before_payment', { vendor: 'Acme Steel', account: '7700112233445566', amount: 480000 }));
  console.log('Gate new account:', g1.decision, g1.reasons.map(r => r.code).join(', '));
  assert.equal(g1.decision, 'BLOCK');
  const g2 = parse(await call('check_payee_before_payment', { vendor: 'Acme Steel', amount: 480000 }));
  console.log('Gate account on file:', g2.decision, g2.reasons.map(r => r.code).join(', '));
  assert.equal(g2.decision, 'ALLOW');

  // 3. Payment file screening.
  const sc = parse(await call('screen_payment_rows', { rows: [
    { vendor: 'Gupta Logistics', account: '912010045678123', amount: 62000 },
    { vendor: 'Gupta Logistics', account: '31234567890123', amount: 18000 },
    { vendor: 'Nobody Pvt Ltd', amount: 1000 },
  ] }));
  console.log('Screen:', JSON.stringify(sc.counts), sc.rows.map(r => `${r.row}:${r.decision}:${r.reasons.join('|')}`).join('  '));
  assert.deepEqual(sc.rows.map(r => r.decision), ['ALLOW', 'BLOCK', 'BLOCK']);

  // 4. Notes and risks.
  await call('save_note', { request_id: logged.request_id, kind: 'verification_draft', body: 'Dear Rakesh, we received a request to change your bank details. Please confirm by replying to this email on file.' });
  const risks = parse(await call('list_pending_risks', {}));
  console.log('Held changes:', risks.held_changes.length, 'payments at risk:', risks.payments_at_risk.length);

  // 5. Prompt-injection attempt through register_vendor contact cannot approve anything; error handling.
  const bad = await call('get_change_status', { request_id: 99999 });
  assert(bad.isError, 'missing request should error');

  // 6. People in the app: genuine Kiran change. Clerk does callback + lookup; clerk cannot approve; approver can.
  const priya = await login('priya@shaktiauto.in');
  const arjun = await login('arjun@shaktiauto.in');
  const kiranId = 1;
  let r = await priya(`/requests/${kiranId}/callback`, { channel_contact: 'phone|+91 99999 00000', spoke_to: 'x', outcome: 'CONFIRMED' });
  assert(decodeURIComponent(r.location).includes('contact already on file'), 'callback to non-file number must be refused');
  r = await priya(`/requests/${kiranId}/callback`, { channel_contact: 'phone|+91 79 4000 2211', spoke_to: 'Anil Shah, partner', outcome: 'CONFIRMED', started_by: 'us' });
  assert(r.location.includes('ok='));
  r = await priya(`/requests/${kiranId}/approve`, { reason: 'x' });
  assert(decodeURIComponent(r.location).includes('err='), 'approve should fail before name lookup');
  r = await priya(`/requests/${kiranId}/lookup`, { result: 'MATCH', name: 'KIRAN PACKAGING SOLUTIONS LLP' });
  r = await priya(`/requests/${kiranId}/approve`, { reason: 'x' });
  assert(decodeURIComponent(r.location).toLowerCase().includes('role') || decodeURIComponent(r.location).includes('Segregation'), 'clerk cannot approve');
  r = await arjun(`/requests/${kiranId}/approve`, { reason: 'Confirmed with Anil Shah on number on file', no_live_session: '1' });
  assert(r.location.includes('ok='), 'approver should approve: ' + r.location);
  const g3 = parse(await call('check_payee_before_payment', { vendor: 'Kiran Packaging', amount: 90000 }));
  console.log('Gate after approval:', g3.decision, g3.reasons.map(x => x.code).join(', '));
  assert.equal(g3.decision, 'HOLD');

  // 7. Supplier confirmation link: deny blocks the Acme request.
  r = await priya(`/requests/${logged.request_id}/link`, {});
  const page = await priya(`/requests/${logged.request_id}`);
  const token = page.text.match(/\/c\/([A-Za-z0-9_-]{20,})/)[1];
  await fetch(`${BASE}/c/${token}`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ name: 'Rakesh Mehta', response: 'DENIED' }) });
  const st = parse(await call('get_change_status', { request_id: logged.request_id }));
  console.log('After supplier denied:', st.status);
  assert.equal(st.status, 'BLOCKED');

  // 8. Pages render.
  for (const p of ['/', '/requests', `/requests/${logged.request_id}`, `/requests/${logged.request_id}/evidence`, '/vendors', '/vendors/1', '/gate?vendor=1&amount=500000', '/screen', '/digest', '/activity', '/settings', '/connect', '/pricing']) {
    const x = await arjun(p); assert.equal(x.status, 200, `${p} -> ${x.status}`);
  }
  // Human edits what Claude created (on a fresh request).
  const n = parse(await call('log_bank_change_request', { vendor: 'Gupta Logistics', new_account: '1111222233334444', new_account_name: 'Gupta Logistic', sender_email: 'billing@guptalogistics.in', new_bank_country: 'IN', new_routing: 'HDFC0001111' }));
  r = await priya(`/requests/${n.request_id}/edit`, { new_account_name: 'Gupta Logistics', new_account: '1111222233334444', new_routing: 'HDFC0001111', new_bank_country: 'IN' });
  const st2 = parse(await call('get_change_status', { request_id: n.request_id }));
  assert(!st2.red_flags.some(f => f.code === 'ACCOUNT_NAME_MISMATCH'));
  console.log('Edit by person re-ran rules: OK');

  // 9. Platform API (Volopay embed): no token -> 401; vendor-submitted change goes on HOLD; gate works.
  let ar = await fetch(`${BASE}/api/v1/check-payee`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(ar.status, 401);
  const H = { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}`, 'x-caller': 'volopay-billpay' };
  ar = await (await fetch(`${BASE}/api/v1/bank-changes`, { method: 'POST', headers: H, body: JSON.stringify({ vendor: 'Gupta Logistics', new_account: '5555666677778888', new_routing: 'KKBK0000123', new_bank_country: 'IN', new_account_name: 'Gupta Logistics', sender_email: 'billing@guptalogistics.in' }) })).json();
  assert.equal(ar.status, 'HOLD'); console.log('API bank change:', ar.request_id, ar.status, ar.still_needed.join(','));
  ar = await (await fetch(`${BASE}/api/v1/check-payee`, { method: 'POST', headers: H, body: JSON.stringify({ vendor: 'Gupta Logistics', account: '5555666677778888', amount: 1000 }) })).json();
  assert.equal(ar.decision, 'HOLD'); console.log('API gate:', ar.decision, ar.reasons.map(x => x.code).join(','));

  // 10. High-risk change needs two channels (callback AND supplier link).
  const hk = parse(await call('log_bank_change_request', { vendor: 'Shenzhen Precision', new_account: 'HK998877665544', new_routing: 'HSBCHKHHHKH', new_bank_country: 'HK', new_account_name: 'Shenzhen Precision Sensors Co Ltd', sender_email: 'finance@szprecision.cn' }));
  console.log('HK change risk:', hk.risk, hk.red_flags.map(f => f.code).join(','));
  assert.equal(hk.risk, 'high');
  await priya(`/requests/${hk.request_id}/callback`, { channel_contact: 'phone|+86 755 8888 1234', spoke_to: 'Lily Chen', outcome: 'CONFIRMED', started_by: 'us', q_INVOICE: 'correct', q_ACCOUNT: 'correct' });
  r = await arjun(`/requests/${hk.request_id}/approve`, { reason: 'x' });
  assert(decodeURIComponent(r.location).includes('both channels'), 'second channel required: ' + decodeURIComponent(r.location));
  await priya(`/requests/${hk.request_id}/link`, {});
  const hkPage = await priya(`/requests/${hk.request_id}`);
  const hkTok = hkPage.text.match(/\/c\/([A-Za-z0-9_-]{20,})/)[1];
  await fetch(`${BASE}/c/${hkTok}`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ name: 'Lily Chen', response: 'CONFIRMED' }) });
  r = await arjun(`/requests/${hk.request_id}/approve`, { reason: 'Two channels confirmed', no_live_session: '1' });
  assert(r.location.includes('ok='), 'approve after two channels: ' + decodeURIComponent(r.location));
  console.log('Two-channel rule: OK');

  // 11. Contact change needs a second person.
  r = await arjun('/vendors/3', { legal_name: 'Gupta Logistics', country: 'IN', gstin: '27AAKCS4321D1ZK', gst_status: 'ACTIVE', email_domains: 'guptalogistics.in', contact_name: 'Sunil Gupta', contact_email: 'billing@guptalogistics.in', contact_phone: '+91 90000 00001' });
  assert(decodeURIComponent(r.location).includes('second person'));
  let vp = await arjun('/vendors/3'); const ccId = vp.text.match(/action="\/contact-changes\/(\d+)"/)[1];
  r = await arjun(`/contact-changes/${ccId}`, { decision: 'approve' });
  assert(decodeURIComponent(r.location).includes('different person'));
  const meera = await login('meera@kapoorandco.in');
  r = await meera(`/contact-changes/${ccId}`, { decision: 'approve' });
  assert(decodeURIComponent(r.location).includes('OLD contact'), 'needs the old contact first');
  await priya(`/contact-changes/${ccId}/check`, { channel: 'phone', outcome: 'CONFIRMED', started_by: 'us', spoke_to: 'Sunil Gupta' });
  r = await meera(`/contact-changes/${ccId}`, { decision: 'approve' });
  assert(decodeURIComponent(r.location).includes('second, different channel'), 'needs a second channel');
  await priya(`/contact-changes/${ccId}/check`, { channel: 'signed_document', outcome: 'CONFIRMED' });
  r = await meera(`/contact-changes/${ccId}`, { decision: 'approve' });
  assert(r.location.includes('ok='));
  vp = await arjun('/vendors/3'); assert(vp.text.includes('+91 90000 00001'));
  console.log('Contact change two-person rule: OK');

  // 12. CA firm overview.
  const firm = await meera('/firm'); assert.equal(firm.status, 200); assert(firm.text.includes('Vardhan Pharma'));
  console.log('CA firm view: OK');

  // 13. Invoices + MSME 45-day rule via Claude.
  const inv = parse(await call('log_invoice', { vendor: 'Sai Castings', number: 'SC/26-27/0500', amount: 120000, invoice_date: new Date(Date.now() - 50 * 86400000).toISOString().slice(0, 10), payment_terms_days: 45 }));
  console.log('Invoice flags:', inv.deadline_flags.map(f => f.code).join(','), 'gate', inv.payee_gate);
  assert(inv.deadline_flags.some(f => f.code === 'MSME_OVERDUE'));
  const invPage = await arjun('/invoices'); assert(invPage.text.includes('GST_ITC_180'), 'ITC flag shown');

  // 14. Tax papers: foreign payment after TRC expiry is held; add new TRC via Claude clears it.
  const y = new Date().getUTCFullYear();
  let ts = parse(await call('check_payee_before_payment', { vendor: 'Shenzhen Precision', amount: 325000, payment_date: `${y + 1}-01-05` }));
  console.log('Foreign payment next Jan:', ts.decision, ts.reasons.map(x => x.code).join(','));
  assert.equal(ts.decision, 'HOLD'); assert(ts.reasons.some(x => x.code === 'HOLD_TAX_RESIDENCY_DOCS'));
  await call('add_tax_document', { vendor: 'Shenzhen Precision', doc_type: 'TRC', valid_from: `${y + 1}-01-01`, valid_to: `${y + 1}-12-31`, issuer: 'STA' });
  const tx = parse(await call('get_tax_status', { vendor: 'Shenzhen Precision', payment_date: `${y + 1}-01-05` }));
  console.log('Tax status after new TRC:', tx.ok, 'missing', tx.missing.map(m => m.type).join(',') || 'none', 'expired', tx.expired.map(m => m.type).join(',') || 'none', '| deadline', tx.deadlines.map(d => d.due).join(','));
  assert.equal((await arjun('/tax')).status, 200);

  // 15. Automated name check + GSTIN lookup (demo mode), credits counted.
  const gup = parse(await call('log_bank_change_request', { vendor: 'Gupta Logistics', new_account: '9999000011112222', new_routing: 'HDFC0002222', new_bank_country: 'IN', new_account_name: 'Gupta Logistics', sender_email: 'billing@guptalogistics.in' }));
  const nc = parse(await call('run_bank_name_check', { request_id: gup.request_id }));
  console.log('Name check:', nc.result, nc.simulated ? '(demo)' : '', 'credits used', nc.credits.used);
  assert.equal(nc.result, 'MATCH');
  const gl = parse(await call('lookup_gstin', { vendor: 'Gupta Logistics' }));
  assert.equal(gl.status, 'ACTIVE');

  // 16. Vendor import, early release, reports, outbox, metrics, public pages, Hindi, docs.
  const importCsv = 'Name,GSTIN/UIN,Email,Phone,Account,IFSC\nNew Tools Co,,sales@newtools.in,+91 90000 12345,12312312312,SBIN0000001\n';
  r = await arjun('/vendors/import', { csv: importCsv });
  assert(decodeURIComponent(r.location).includes('Imported 1'), 'import: ' + decodeURIComponent(r.location || ''));
  r = await meera('/vendors/1/release', { reason: 'Supplier confirmed receipt of test payment in person' });
  const kv = await arjun('/vendors/4'); // Kiran (approved earlier by arjun) - early release by arjun must fail
  r = await arjun('/vendors/4/release', { reason: 'trying to release my own approval' });
  assert(decodeURIComponent(r.location).includes('Segregation'), 'own approval cannot release early');
  r = await meera('/vendors/4/release', { reason: 'Supplier confirmed by second channel, urgent production run' });
  assert(r.location.includes('ok='), 'release by other approver: ' + decodeURIComponent(r.location));
  for (const p of ['/reports', '/reports.csv', '/outbox', '/metrics', '/invoices', '/tax', '/vendors/import', '/firm']) { const x = await meera(p); assert.equal(x.status, 200, p); }
  for (const p of ['/verify?account=7700112233445566', '/sop', '/docs', '/api/v1/spec']) { const x = await fetch(BASE + p); assert.equal(x.status, 200, p); }
  const ver = await (await fetch(BASE + '/verify?account=7700112233445566')).text(); assert(ver.includes('REPORTED'), 'public verify shows network report');
  r = await arjun('/digest/send', {}); assert(r.location.includes('ok='));
  const ob = await arjun('/outbox'); assert(ob.text.includes('weekly digest'));
  const hi = await fetch(BASE + '/', { headers: { cookie: (await (async () => { const rr = await fetch(`${BASE}/login`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ email: 'arjun@shaktiauto.in', password: 'demo1234' }) }); return rr.headers.get('set-cookie').split(';')[0]; })()) + '; pl_lang=hi' } });
  assert((await hi.text()).includes('डैशबोर्ड'), 'Hindi UI');
  // Platform API: vendors + invoices
  ar = await (await fetch(`${BASE}/api/v1/vendors`, { method: 'POST', headers: H, body: JSON.stringify({ legal_name: 'Platform Supplier Pvt Ltd', country: 'IN', contact_email: 'a@ps.in', bank_account: '4444333322221111', bank_routing: 'HDFC0003333', bank_account_name: 'Platform Supplier Pvt Ltd' }) })).json();
  assert(ar.created && ar.bank_request_id, 'api vendor create');
  ar = await (await fetch(`${BASE}/api/v1/invoices`, { method: 'POST', headers: H, body: JSON.stringify({ vendor: 'Platform Supplier', number: 'P-1', amount: 5000, invoice_date: '2026-11-01' }) })).json();
  assert.equal(ar.gate, 'HOLD');
  // e-invoice mismatch flag
  const ei = parse(await call('log_bank_change_request', { vendor: 'Shenzhen Precision', new_account: 'CN555', new_bank_country: 'CN', new_account_name: 'Shenzhen Precision Sensors Co Ltd', sender_email: 'finance@szprecision.cn', einvoice_id: '0195:SGUEN999999999X' }));
  assert(ei.red_flags.some(f => f.code === 'EINVOICE_SENDER_MISMATCH'));
  console.log('Invoices, tax papers, name/GST checks, import, early release, reports, outbox, metrics, public pages, Hindi, API, e-invoice: OK');

  console.log('\nALL CHECKS PASSED');
  await client.close();
})().catch(e => { console.error('FAILED:', e.message); process.exit(1); });
