// Tests the safeguards end to end, including attempts to get round them. Run after e2e.js on a freshly seeded app (npm test does both).
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StreamableHTTPClientTransport } = require('@modelcontextprotocol/sdk/client/streamableHttp.js');
const assert = require('assert');
const BASE = process.env.BASE || 'http://localhost:3311', TOKEN = process.env.TOKEN || 'demo-token-123';
const parse = (r) => { const t = r.content[0].text; const i = t.indexOf('{'); return i >= 0 ? JSON.parse(t.slice(i)) : t; };
const form = { 'content-type': 'application/x-www-form-urlencoded' };
async function login(email) {
  const res = await fetch(`${BASE}/login`, { method: 'POST', redirect: 'manual', headers: form, body: new URLSearchParams({ email, password: 'demo1234' }) });
  const cookie = res.headers.get('set-cookie').split(';')[0];
  return async (path, body) => { const r = await fetch(BASE + path, { method: body ? 'POST' : 'GET', redirect: 'manual', headers: { cookie, ...form, referer: BASE + path }, body: body ? new URLSearchParams(body) : undefined }); return { status: r.status, loc: decodeURIComponent(r.headers.get('location') || ''), text: await r.text() }; };
}
const ok = (r, m) => assert(r.loc.includes('ok='), `${m}: ${r.loc}`);
const no = (r, text, m) => assert(r.loc.includes('err=') && r.loc.toLowerCase().includes(text.toLowerCase()), `${m || text}: ${r.loc}`);
const H = { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}`, 'x-caller': 'volopay-billpay' };
const api = async (path, body) => (await fetch(`${BASE}/api/v1${path}`, { method: body ? 'POST' : 'GET', headers: H, body: body && JSON.stringify(body) })).json();

(async () => {
  const client = new Client({ name: 'safeguards', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${BASE}/mcp/${TOKEN}`)));
  const raw = (name, args) => client.callTool({ name, arguments: args }), call = async (n, a) => parse(await raw(n, a));
  const priya = await login('priya@shaktiauto.in'), arjun = await login('arjun@shaktiauto.in'), meera = await login('meera@kapoorandco.in');
  const link = async (id, answer) => { await priya(`/requests/${id}/link`, {}); const t = [...(await priya(`/requests/${id}`)).text.matchAll(/\/c\/([A-Za-z0-9_-]{20,})/g)].pop()[1]; await fetch(`${BASE}/c/${t}`, { method: 'POST', redirect: 'manual', headers: form, body: new URLSearchParams({ name: 'S', response: answer }) }); };
  const mk = async (name, extra = {}) => { const v = await call('register_vendor', { legal_name: name, country: 'IN', email_domains: `${extra.d || 'example'}.in`, contact_email: `ap@${extra.d || 'example'}.in`, contact_phone: extra.phone, ...extra.v }); return v.vendor_id; };

  // 1. Passcode and who started the call.
  const sai = await call('log_bank_change_request', { vendor: 'Sai Castings', new_account: '700011112222', new_routing: 'HDFC0001111', new_bank_country: 'IN', new_account_name: 'Sai Castings Pvt Ltd', sender_email: 'accounts@saicastings.in' });
  const S = `/requests/${sai.request_id}`, saiPhone = 'phone|+91 98230 11122', yes = { spoke_to: 'Vikas', outcome: 'CONFIRMED', started_by: 'us' };
  no(await arjun('/vendors/5/passcode', { passcode: 'attacker code' }), 'on hold', 'passcode cannot be swapped during a request');
  no(await priya('/vendors/3/passcode', { passcode: 'long enough' }), 'Only an approver');
  no(await priya(`${S}/callback`, { channel_contact: saiPhone, ...yes, started_by: 'them', passcode: 'blue river 47' }), 'Hang up');
  no(await priya(`${S}/callback`, { channel_contact: 'whatsapp|+91 98230 11122', ...yes, passcode: 'blue river 47' }), 'phone call');
  no(await priya(`${S}/callback`, { channel_contact: saiPhone, ...yes, passcode: 'wrong' }), 'passcode was wrong');
  let st = await call('get_change_status', { request_id: sai.request_id });
  assert.equal(st.risk, 'high', 'a failed passcode raises the risk'); assert(st.red_flags.some(f => f.code === 'VERIFICATION_FAILED'));
  no(await priya(`${S}/callback`, { channel_contact: saiPhone, ...yes, passcode: 'Blue  River 47' }), '2 challenge questions');
  no(await priya(`${S}/callback`, { channel_contact: saiPhone, ...yes, passcode: 'Blue River 47', q_INVOICE: 'correct', q_ACCOUNT: 'wrong' }), 'answered wrongly');
  ok(await priya(`${S}/callback`, { channel_contact: saiPhone, ...yes, passcode: 'Blue River 47', q_INVOICE: 'correct', q_ACCOUNT: 'correct' }), 'right passcode and answers');
  await link(sai.request_id, 'CONFIRMED');
  await priya(`${S}/lookup`, { result: 'CLOSE_MATCH', name: 'SAI CASTING' });
  no(await arjun(`${S}/approve`, { reason: 'ok', no_live_session: '1' }), 'close match', 'close match needs a reason');
  no(await arjun(`${S}/approve`, { reason: 'Bank drops the final s in its records' }), 'not approving during a call');
  ok(await arjun(`${S}/approve`, { reason: 'Bank drops the final s in its records', no_live_session: '1' }), 'approve');
  const ev = (await arjun(`${S}/evidence`)).text; assert(ev.includes('Passcode: correct') && ev.includes('Confirmed by the approver')); assert(!/blue river/i.test(ev + (await arjun('/activity')).text), 'passcode never shown');
  console.log('Passcode, challenge questions, live-call rule, close match: OK');

  // 2. Contact change: cooling-off, combined attack flag, denial, no self-approval.
  await arjun('/settings', { cooling_off_hours: 24, first_payment_cap: 100000, large_invoice_threshold: 200000, invoice_window_days: 14, require_name_lookup: 1, network_opt_in: 1, treaty_module: 1, country: 'IN', chase_hours: 12, contact_cooling_hours: 24, recheck_days: 365, dormant_days: 180 });
  const g = await call('log_bank_change_request', { vendor: 'Gupta Logistics', new_account: '313131313131', new_routing: 'HDFC0001111', new_bank_country: 'IN', new_account_name: 'Gupta Logistics', sender_email: 'billing@guptalogistics.in' });
  assert(g.red_flags.some(f => f.code === 'CONTACT_RECENTLY_CHANGED'), 'bank change right after contact change is flagged');
  no(await priya(`/requests/${g.request_id}/callback`, { channel_contact: 'phone|+91 90000 00001', ...yes, q_INVOICE: 'correct', q_ACCOUNT: 'correct' }), 'cooling-off');
  const cv = await mk('Contact Test Pvt Ltd', { d: 'contacttest', phone: '+91 90000 22222' });
  const ask = async () => { await arjun(`/vendors/${cv}`, { contact_phone: '+91 90000 33333' }); return (await arjun(`/vendors/${cv}`)).text.match(/action="\/contact-changes\/(\d+)"/)[1]; };
  let cc = await ask();
  no(await priya(`/contact-changes/${cc}/check`, { channel: 'phone', outcome: 'CONFIRMED', started_by: 'them' }), 'your team started');
  await meera(`/contact-changes/${cc}/check`, { channel: 'phone', outcome: 'CONFIRMED', started_by: 'us' }); await priya(`/contact-changes/${cc}/check`, { channel: 'in_person', outcome: 'CONFIRMED' });
  no(await meera(`/contact-changes/${cc}`, { decision: 'approve' }), 'you confirmed');
  await priya(`/contact-changes/${cc}/check`, { channel: 'email', outcome: 'DENIED' });
  assert((await arjun(`/vendors/${cv}`)).text.includes('+91 90000 22222'), 'denied change leaves the old phone');
  console.log('Contact change control: OK');

  // 3. Cross-border check.
  const cb = await call('log_bank_change_request', { vendor: 'Shenzhen Precision', new_account: 'CN777888999', new_bank_country: 'CN', new_account_name: 'Shenzhen Precision Sensors Co Ltd', sender_email: 'finance@szprecision.cn' });
  const X = `/requests/${cb.request_id}`, need = async () => (await api(`/bank-changes/${cb.request_id}`)).still_needed;
  no(await priya(`${X}/cross-border`, { code: 'MTCH', reference: '' }), 'reference');
  await priya(`${X}/cross-border`, { code: 'PENDING', reference: 'Swift 1' }); assert((await need()).includes('NAME_CHECK_PENDING'));
  await priya(`${X}/cross-border`, { code: 'NMTC', reference: 'Swift 1' }); assert((await need()).includes('NAME_LOOKUP_MISMATCH'));
  await priya(`${X}/cross-border`, { code: 'MBAM', name: 'Shenzhen Precision Sensor', reference: 'Swift 1' }); assert((await need()).includes('CLOSE_MATCH_NEEDS_TWO_CHANNELS'));
  await priya(`${X}/cross-border`, { code: 'MTCH', reference: 'Swift 1' }); assert(!(await need()).some(c => /NAME|MATCH/.test(c)));
  // Waiting for the bank abroad: stays on hold, asks by itself, and the reply is only a proposal.
  const wait = (chase_email) => priya(`${X}/cross-border`, { code: 'PENDING', reference: 'Swift 2', chase_email });
  no(await wait('ap@gmail.com'), 'free email'); no(await wait('finance@szprecision.cn'), "supplier's"); ok(await wait('checks@provider-bank.com'), 'chase address');
  assert((await need()).includes('NAME_CHECK_PENDING')); no(await arjun(`${X}/approve`, { reason: 'cannot wait any longer', no_live_session: '1' }), 'until the bank abroad answers');
  ok(await priya(`${X}/chase`, {}), 'ask again'); const tk = (await arjun('/outbox')).text.match(/\/bank-check\/([A-Za-z0-9_-]{20,})/)[1];
  const bank = (code) => fetch(`${BASE}/bank-check/${tk}`, { method: 'POST', redirect: 'manual', headers: form, body: new URLSearchParams({ code, name: 'Shenzhen Precision Sensors', responder: 'Wei, checks team' }) });
  await bank('PENDING'); assert((await arjun(X)).text.includes('Follow-ups sent: 1 of 14'), 'not yet keeps it waiting');
  await bank('MTCH'); assert((await need()).includes('NAME_CHECK_PENDING'), 'a reply alone does not release the hold');
  assert((await arjun(X)).text.includes('The bank answered: MTCH')); no(await priya(`${X}/chase`, {}), 'Nothing to follow up');
  await priya(`${X}/cross-border`, { code: 'MTCH', reference: 'Swift 2' }); assert(!(await need()).includes('NAME_CHECK_PENDING')); assert.equal((await fetch(`${BASE}/bank-check/${tk}`)).status, 404, 'old link closed');
  await priya(`${X}/cross-border`, { code: 'CLOSED', reference: 'Swift 2' }); assert((await need()).includes('NAME_LOOKUP_MISMATCH'), 'closed account cannot be approved');
  await priya(`${X}/cross-border`, { code: 'INCOMPLETE', reference: 'Swift 2' }); assert((await need()).includes('NAME_CHECK_INCOMPLETE'));
  await priya(`${X}/cross-border`, { code: 'REFUSED', reference: 'Swift 2' }); assert((await need()).includes('NO_BANK_ANSWER_NEEDS_TWO_CHANNELS'));
  console.log('Cross-border check: OK');

  // 4. Risk signals and age flags.
  const rv = await mk('Risk Test Pvt Ltd', { d: 'risktest', phone: '+91 91111 22222', v: { incorporated_on: new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10) } });
  const rq = await call('log_bank_change_request', { vendor: 'Risk Test', new_account: '424242424242', new_routing: 'HDFC0001111', new_bank_country: 'IN', new_account_name: 'Risk Test Pvt Ltd', sender_email: 'ap@risktest.in', account_opened_on: new Date(Date.now() - 5 * 864e5).toISOString().slice(0, 10) });
  for (const c of ['ACCOUNT_RECENTLY_OPENED', 'COMPANY_RECENTLY_FORMED']) assert(rq.red_flags.some(f => f.code === c), c);
  ok(await priya('/signals', { kind: 'PHONE', value: '091111-22222', level: 'HIGH', source: 'DoT Financial Fraud Risk Indicator (via bank)' }), 'phone signal');
  assert((await call('get_change_status', { request_id: rq.request_id })).red_flags.some(f => f.code === 'PHONE_ON_FILE_RISK'), 'open request re-checked');
  const sg = await api('/risk-signals', { kind: 'ACCOUNT', value: '4242 4242 4242', level: 'VERY_HIGH', source: 'Your bank' }); assert(sg.signal_id);
  assert.equal((await call('get_change_status', { request_id: rq.request_id })).risk, 'critical');
  assert.equal((await api('/check-payee', { vendor: 'Risk Test', account: '424242424242', amount: 1 })).decision, 'BLOCK');
  no(await priya(`/signals/${sg.signal_id}/remove`, { reason: 'trying as a clerk' }), 'Only an approver');
  ok(await arjun(`/signals/${sg.signal_id}/remove`, { reason: 'Bank confirmed it was a mistake' }), 'remove');
  assert.equal((await api('/check-payee', { vendor: 'Risk Test', account: '424242424242', amount: 1 })).decision, 'HOLD');
  assert((await api('/risk-signals', { kind: 'ACCOUNT', value: '1', level: 'LOW', source: 'x' })).error);
  console.log('Risk signals and age flags: OK');

  // 5. Blocklist: hunch is not shared, evidence is, dispute does not lift the block until reviewed.
  const rep = async (a) => (await (await fetch(`${BASE}/verify?account=${a}`)).text()).includes('REPORTED');
  await priya(`/requests/${rq.request_id}/reject`, { reason: 'looks odd to me somehow', fraud: '1' }); assert(!(await rep('424242424242')), 'clerk hunch is not shared');
  const b2 = await call('log_bank_change_request', { vendor: 'Contact Test', new_account: '515151515151', new_routing: 'HDFC0001111', new_bank_country: 'IN', new_account_name: 'Other Name Traders', sender_email: 'ap@contacttest.in' });
  await arjun(`/requests/${b2.request_id}/reject`, { reason: 'Different name and supplier unreachable', fraud: '1' }); assert(await rep('515151515151'), 'evidence-based block is shared');
  await fetch(`${BASE}/dispute`, { method: 'POST', redirect: 'manual', headers: form, body: new URLSearchParams({ account: '515151515151', email: 'owner@other.in', reason: 'This is our genuine business account' }) });
  assert(await rep('515151515151'), 'dispute alone does not lift the block');
  const dp = (await arjun('/blocklist')).text.match(/action="\/disputes\/(\d+)"/)[1];
  no(await arjun(`/disputes/${dp}`, { decision: 'correct', reason: 'I made a mistake here' }), 'different person');
  ok(await meera(`/disputes/${dp}`, { decision: 'correct', reason: 'Bank letter proves ownership' }), 'correct'); assert(!(await rep('515151515151')), 'withdrawn');
  console.log('Shared blocklist rules: OK');

  // 6. Fraud reports and recall.
  const t = (h) => new Date(Date.now() - h * 36e5).toISOString();
  const fr = await call('report_suspected_fraud', { description: 'Paid a fake account', vendor: 'Acme Steel', money_sent: true, amount: 200000, paid_at: t(48), discovered_at: t(2), account: '616161616161', country: 'IN' });
  assert(fr.steps.some(s => s.includes('1930')) && fr.recall_letter.includes('616161616161') && fr.recall_letter.includes('₹2,00,000'));
  assert.equal((await api('/check-payee', { vendor: 'Acme Steel', account: '616161616161', amount: 1 })).reasons.some(r => r.code === 'HOLD_ACCOUNT_IN_FRAUD_REPORT'), true);
  assert((await raw('report_suspected_fraud', { description: 'x', money_sent: true })).isError);
  const F = `/fraud-reports/${fr.report.slice(3)}`;
  ok(await priya(`${F}/step`, { code: 'BANK_RECALL', note: 'Case 9' }), 'step'); no(await priya(`${F}/step`, { code: 'BANK_RECALL' }), 'already');
  no(await priya(`${F}/close`, { outcome: 'CONFIRMED', reason: 'finished checking' }), 'Only an approver'); no(await arjun(`${F}/close`, { outcome: 'CONFIRMED', amount_recovered: 300000, reason: 'finished checking' }), 'between 0');
  ok(await arjun(`${F}/close`, { outcome: 'CONFIRMED', amount_recovered: 50000, reason: 'Bank returned part of it' }), 'close');
  const an = await priya('/fraud-reports', { description: 'Colleague asked me to skip a check', money_sent: '0', anonymous: '1' }); ok(an, 'anonymous');
  const ap = (await arjun(an.loc.split('?')[0])).text; assert(ap.includes('reported by anonymous') && !ap.includes('reported by priya'));
  assert(!(await arjun('/activity')).text.split('fraud.reported')[0].slice(-400).includes('priya@'), 'audit log hides the name too');
  const rs = (await arjun('/results')).text; assert(rs.includes('<b>25%</b>') && rs.includes('<b>2 hours</b>') && rs.includes('<b>1.9 days</b>'), 'results maths');
  console.log('Fraud reports, recall and results: OK');

  // 7. Supplier review.
  await arjun('/supplier-review/employee', { name: 'Test Employee', phone: '9111122222' });
  const rf = await call('review_supplier_list', {}); console.log('Findings:', rf.findings.map(f => f.code).join(', '));
  for (const c of ['RECHECK_DUE', 'EMPLOYEE_LINK', 'PHONE_RISK_SIGNAL']) assert(rf.findings.some(f => f.code === c), c);
  await priya('/supplier-review/recheck', { vendor: 1, result: 'MISMATCH', reference: 'NEFT look-up' });
  assert((await api('/check-payee', { vendor: 'Acme Steel', amount: 100 })).reasons.some(r => r.code === 'HOLD_RECHECK_FAILED'));
  no(await priya('/supplier-review/recheck', { vendor: 1, result: 'MATCH', reference: 'NEFT look-up' }), 'Only an approver'); ok(await arjun('/supplier-review/recheck', { vendor: 1, result: 'MATCH', reference: 'NEFT look-up 2' }), 'clear');
  assert.equal((await api('/check-payee', { vendor: 'Acme Steel', amount: 100 })).decision, 'ALLOW');
  console.log('Supplier review: OK');

  // 8. AI agent payments. Kiran (id 4) was approved in e2e.js and its cooling-off was ended: a changed payee.
  const pay = (amount, ref, agent = 'ap-bot') => api('/check-payee', { vendor: 'Kiran Packaging', amount, agent_id: agent, payment_reference: ref });
  assert.equal((await api('/check-payee', { vendor: 'Kiran Packaging', amount: 5000 })).decision, 'ALLOW', 'a person is not affected');
  assert.equal((await pay(5000, 'P1')).reasons[0].code, 'HOLD_AGENT_NEEDS_HUMAN_APPROVAL');
  no(await priya('/agents', { vendor_id: 4, agent_id: 'ap-bot', max_amount: 6000 }), 'Only an approver'); ok(await arjun('/agents', { vendor_id: 4, agent_id: 'ap-bot', max_amount: 6000 }), 'approve agent');
  assert.equal((await pay(7000, 'P1')).decision, 'HOLD', 'over the limit'); assert.equal((await pay(5000, 'P1', 'other-bot')).decision, 'HOLD', 'other agent'); assert.equal((await pay(5000, '')).decision, 'HOLD', 'no reference');
  assert.equal((await pay(5000, 'P1')).decision, 'ALLOW'); assert.equal((await pay(5000, 'P1')).decision, 'ALLOW', 'same payment can be re-checked'); assert.equal((await pay(5000, 'P2')).decision, 'HOLD', 'works once');
  assert.equal((await api('/check-payee', { vendor: 'Acme Steel', amount: 100, agent_id: 'ap-bot' })).decision, 'ALLOW', 'established payee');
  console.log('AI agent approvals: OK');

  // 8b. Two approvers above a set amount.
  const P = { cooling_off_hours: 24, first_payment_cap: 100000, large_invoice_threshold: 200000, invoice_window_days: 14, require_name_lookup: 1, network_opt_in: 1, treaty_module: 1, country: 'IN', chase_hours: 12, contact_cooling_hours: 24, recheck_days: 365, dormant_days: 180 };
  await arjun('/settings', { ...P, second_approval_over: 1000000 });
  await mk('Big Amount Pvt Ltd', { d: 'bigamount', phone: '+91 92222 11111' });
  const ba = await call('log_bank_change_request', { vendor: 'Big Amount', new_account: '818181818181', new_routing: 'HDFC0001111', new_bank_country: 'IN', new_account_name: 'Big Amount Pvt Ltd', sender_email: 'ap@bigamount.in', amount_mentioned: 1500000 });
  const Q = `/requests/${ba.request_id}`, okay = { reason: 'Confirmed on the number on file', no_live_session: '1' };
  ok(await priya(`${Q}/callback`, { channel_contact: 'phone|+91 92222 11111', ...yes }), 'call'); await priya(`${Q}/lookup`, { result: 'MATCH', name: 'BIG AMOUNT PVT LTD' });
  ok(await arjun(`${Q}/approve`, okay), 'first'); assert.equal((await api(`/bank-changes/${ba.request_id}`)).status, 'HOLD', 'one approval is not enough');
  no(await arjun(`${Q}/approve`, okay), 'different approver'); ok(await meera(`${Q}/approve`, okay), 'second'); assert.equal((await api(`/bank-changes/${ba.request_id}`)).status, 'APPROVED');
  await arjun('/settings', P); console.log('Two approvers for large amounts: OK');

  // 9. Compliance, benchmark, pages.
  no(await priya('/compliance/NACHA', { notes: 'reviewed everything' }), 'Only an approver'); ok(await arjun('/compliance/NACHA', { notes: 'Reviewed rules and holds' }), 'review');
  for (const p of ['/', '/safeguards', '/fraud-reports', F, '/supplier-review', '/signals', '/blocklist', '/agents', '/results', '/compliance', '/settings', '/vendors/4', '/vendors/5', X]) { const r = await arjun(p); assert.equal(r.status, 200, p); assert(!/undefined|\[object|NaN/.test(r.text), `${p} shows a raw value`); }
  for (const p of ['/dispute', '/benchmark', '/sop', '/docs', '/api/v1/spec']) assert.equal((await fetch(BASE + p)).status, 200, p);
  assert((await (await fetch(`${BASE}/benchmark`)).text()).includes('Not published yet'), 'benchmark hidden below 5 companies');
  assert.equal((await fetch(`${BASE}/fraud-reports`, { redirect: 'manual' })).status, 302, 'login needed');
  const vard = await fetch(`${BASE}/api/v1/fraud-reports/9999`, { headers: H }); assert.equal(vard.status, 422);
  console.log('\nALL SAFEGUARD CHECKS PASSED');
  await client.close();
})().catch(e => { console.error('FAILED:', e.message, (e.stack || '').split('\n').find(l => l.includes('safeguards.js:'))); process.exit(1); });
