// Demo data: a Pune auto-components maker, its suppliers, and a CA firm with a second client.
const crypto = require('crypto');
const { get, run, now, db } = require('./db');
const S = require('./service');
const { hashPw } = require('./web');

const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
const day = (n) => days(n).slice(0, 10);

function user(email, name) {
  const salt = crypto.randomBytes(12).toString('hex');
  const info = run('INSERT INTO users (email, name, pw_hash, pw_salt) VALUES (?,?,?,?)', email, name, hashPw(process.env.DEMO_PASSWORD || 'demo1234', salt), salt);
  return Number(info.lastInsertRowid);
}

function ws(name, opts) {
  const token = opts.token || crypto.randomBytes(16).toString('hex');
  const info = run(`INSERT INTO workspaces (name, country, mcp_token, cooling_off_hours, first_payment_cap, large_invoice_threshold, invoice_window_days, require_name_lookup, network_opt_in, created_at)
    VALUES (?, 'IN', ?, ?, ?, ?, ?, 1, ?, ?)`, name, token, opts.cooling ?? 24, opts.cap ?? 100000, opts.threshold ?? 200000, 14, opts.network ? 1 : 0, now());
  return Number(info.lastInsertRowid);
}

function vendor(w, v) {
  const info = run(`INSERT INTO vendors (workspace_id, legal_name, trade_name, country, gstin, pan, gst_status, email_domains, contact_name, contact_email, contact_phone,
    bank_account, bank_routing, bank_country, bank_account_name, bank_status, bank_verified_at, first_payment_done, created_by, created_at, updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    w, v.legal_name, v.trade_name || null, v.country, v.gstin || null, v.pan || null, v.gst_status || 'ACTIVE', v.email_domains, v.contact_name, v.contact_email, v.contact_phone,
    v.bank_account || null, v.bank_routing || null, v.bank_country || null, v.bank_account_name || null, v.bank_account ? 'VERIFIED' : 'NONE',
    v.bank_account ? days(-120) : null, v.bank_account ? 1 : 0, 'seed', days(-200), days(-120));
  return Number(info.lastInsertRowid);
}

function seed(force) {
  const has = get('SELECT count(*) AS c FROM workspaces').c;
  if (has && !force) return false;
  if (force) {
    for (const t of ['contact_checks', 'risk_signals', 'network_disputes', 'incidents', 'agent_approvals', 'compliance_reviews', 'webhook_deliveries', 'name_checks', 'network_confirmed', 'outbox', 'tax_documents', 'contact_changes', 'gate_checks', 'network_bad_accounts', 'audit', 'notes', 'confirm_links', 'callbacks', 'change_requests', 'invoices', 'employees', 'vendors', 'sessions', 'memberships', 'users', 'workspaces']) run(`DELETE FROM ${t}`);
  }
  db.exec('BEGIN');
  try {
    const shakti = ws('Shakti Auto Components Pvt Ltd', { network: true, token: process.env.DEMO_MCP_TOKEN });
    const vardhan = ws('Vardhan Pharma Pvt Ltd', { network: true });

    const priya = user('priya@shaktiauto.in', 'Priya Deshmukh');
    const arjun = user('arjun@shaktiauto.in', 'Arjun Rao');
    const meera = user('meera@kapoorandco.in', 'Meera Kapoor (CA)');
    run('INSERT INTO memberships VALUES (?,?,?)', priya, shakti, 'clerk');
    run('INSERT INTO memberships VALUES (?,?,?)', arjun, shakti, 'approver');
    run('INSERT INTO memberships VALUES (?,?,?)', meera, shakti, 'ca');
    run('INSERT INTO memberships VALUES (?,?,?)', meera, vardhan, 'ca');

    const acme = vendor(shakti, { legal_name: 'Acme Steel Industries Pvt Ltd', trade_name: 'Acme Steel', country: 'IN', gstin: '27AACCA1234B1ZG', pan: 'AACCA1234B',
      email_domains: 'acmesteel.in', contact_name: 'Rakesh Mehta (Accounts)', contact_email: 'accounts@acmesteel.in', contact_phone: '+91 98200 45678',
      bank_account: '50200012345678', bank_routing: 'HDFC0001234', bank_country: 'IN', bank_account_name: 'Acme Steel Industries Pvt Ltd' });
    const sz = vendor(shakti, { legal_name: 'Shenzhen Precision Sensors Co Ltd', country: 'CN', email_domains: 'szprecision.cn', contact_name: 'Lily Chen (Finance)',
      contact_email: 'finance@szprecision.cn', contact_phone: '+86 755 8888 1234', bank_account: '4000021219200123456', bank_routing: 'ICBKCNBJSZN', bank_country: 'CN', bank_account_name: 'Shenzhen Precision Sensors Co Ltd' });
    const gupta = vendor(shakti, { legal_name: 'Gupta Logistics', country: 'IN', gstin: '27AAKCS4321D1ZK', email_domains: 'guptalogistics.in', contact_name: 'Sunil Gupta',
      contact_email: 'billing@guptalogistics.in', contact_phone: '+91 98220 33445', bank_account: '912010045678123', bank_routing: 'UTIB0000456', bank_country: 'IN', bank_account_name: 'Gupta Logistics' });
    const kiran = vendor(shakti, { legal_name: 'Kiran Packaging Solutions LLP', country: 'IN', gstin: '24AADCV5678C1ZA', email_domains: 'kiranpack.com', contact_name: 'Anil Shah',
      contact_email: 'anil@kiranpack.com', contact_phone: '+91 79 4000 2211', bank_account: '00112233445566', bank_routing: 'BARB0AHMEDA', bank_country: 'IN', bank_account_name: 'Kiran Packaging Solutions LLP' });

    const sai = vendor(shakti, { legal_name: 'Sai Castings Pvt Ltd', country: 'IN', gstin: '27AABCS1111A1Z' + require('./rules').gstinCheckChar('27AABCS1111A1Z'), pan: 'AABCS1111A',
      email_domains: 'saicastings.in', contact_name: 'Vikas Patil', contact_email: 'accounts@saicastings.in', contact_phone: '+91 98230 11122',
      bank_account: '60012345678901', bank_routing: 'MAHB0000123', bank_country: 'IN', bank_account_name: 'Sai Castings Pvt Ltd' });
    run("UPDATE vendors SET udyam = 'UDYAM-MH-26-0012345', msme_category = 'SMALL' WHERE id = ?", sai);
    run("UPDATE vendors SET einvoice_id = '0195:SGUEN201912345K' WHERE id = ?", sz);

    // Safeguards demo: Sai Castings has a passcode ("blue river 47"); Gupta's account was last checked over a year ago.
    require('./safeguards').setPasscode(shakti, sai, 'blue river 47', { email: 'arjun@shaktiauto.in', role: 'approver' });
    run('UPDATE vendors SET bank_verified_at = ? WHERE id = ?', days(-400), gupta);

    run('INSERT INTO employees (workspace_id, name, bank_account, bank_routing) VALUES (?,?,?,?)', shakti, 'Rohan Kulkarni (Purchase)', '31234567890123', 'SBIN0001111');
    for (const [v, n, a, d, inv] of [[acme, 'INV-AS-2291', 480000, 3, -27], [sz, 'INV-SZ-0912', 325000, 5, -25], [gupta, 'INV-GL-118', 62000, 2, -28], [kiran, 'INV-KP-077', 90000, 6, -24],
      [sai, 'SC/26-27/0412', 214000, 4, -41], [gupta, 'INV-GL-097', 38000, 9, -168]]) {
      run('INSERT INTO invoices (workspace_id, vendor_id, number, amount, due_date, invoice_date, payment_terms_days, source, created_by) VALUES (?,?,?,?,?,?,?,?,?)', shakti, v, n, a, day(d), day(inv), 45, 'seed', 'seed');
    }
    // Foreign supplier's tax papers (India payer needs TRC + Form 10F). TRC runs out at year end.
    const y = new Date().getUTCFullYear();
    run('INSERT INTO tax_documents (workspace_id, vendor_id, doc_type, valid_from, valid_to, issuer, reference, treaty_rate_confirmed, added_by, added_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
      shakti, sz, 'TRC', `${y}-01-01`, `${y}-12-31`, 'Shenzhen Municipal Tax Service, STA', 'TRC-2026-SZ-0441', '10% (India–China DTAA, royalties/FTS), confirmed by Meera Kapoor CA', 'seed', now());
    const fy = new Date().getUTCMonth() >= 3 ? y : y - 1;
    run('INSERT INTO tax_documents (workspace_id, vendor_id, doc_type, valid_from, valid_to, issuer, reference, added_by, added_at) VALUES (?,?,?,?,?,?,?,?,?)',
      shakti, sz, 'FORM_10F', `${fy}-04-01`, `${fy + 1}-03-31`, 'Income-tax e-filing portal', 'ACK-10F-88812', 'seed', now());
    run("UPDATE workspaces SET digest_email = 'finance@shaktiauto.in', retention_days = 365 WHERE id = ?", shakti);

    // A genuine change, logged by the AP clerk, waiting for checks: shows the happy path.
    S.createChangeRequest(shakti, kiran, {
      new_account: '50100987654321', new_routing: 'HDFC0000060', new_bank_country: 'IN', new_account_name: 'Kiran Packaging Solutions LLP', new_bank_name: 'HDFC Bank, Ahmedabad',
      sender_email: 'anil@kiranpack.com', claimed_reason: 'Moving our current account from Bank of Baroda to HDFC from next month.',
      raw_email: 'From: Anil Shah <anil@kiranpack.com>\nSubject: Change of bankers\n\nDear Shakti team,\nWe are moving our current account from Bank of Baroda to HDFC Bank from next month. New details are on our letterhead attached. Please call me on our usual number if you need to confirm.\n\nAnil Shah\nKiran Packaging Solutions LLP',
    }, 'priya@shaktiauto.in', 'user', 'web');

    // Vardhan Pharma (another client of the same CA firm) already blocked the fraud account.
    const medi = vendor(vardhan, { legal_name: 'Medisynth Chemicals Pvt Ltd', country: 'IN', gstin: '24AABCM9876E1Z9', email_domains: 'medisynth.co.in', contact_name: 'Kavita Joshi',
      contact_email: 'accounts@medisynth.co.in', contact_phone: '+91 79 2650 1100', bank_account: '60223344556677', bank_routing: 'KKBK0000810', bank_country: 'IN', bank_account_name: 'Medisynth Chemicals Pvt Ltd' });
    const bad = S.createChangeRequest(vardhan, medi, {
      new_account: '7700112233445566', new_routing: 'ICIC0009999', new_bank_country: 'IN', new_account_name: 'Global Trade Solutions',
      sender_email: 'accounts@medisynth.com', claimed_reason: 'Old account under audit', raw_email: 'Please use our new account immediately, old account is under audit.',
    }, 'Claude (via MCP)', 'claude', 'claude');
    S.logCallback(vardhan, bad.id, { channel: 'phone', contact_used: '+91 79 2650 1100', spoke_to: 'Kavita Joshi', outcome: 'DENIED', notes: 'Supplier never sent this.' }, { email: 'meera@kapoorandco.in', role: 'ca' });
    run('UPDATE change_requests SET created_at = ?, decided_at = ? WHERE id = ?', days(-20), days(-20), bad.id);
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return true;
}

module.exports = { seed };

if (require.main === module) {
  seed(process.argv.includes('--force'));
  console.log('Demo data loaded.');
}
