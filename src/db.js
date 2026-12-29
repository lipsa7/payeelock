// SQLite storage using Node's built-in driver (Node 22.5+). No native modules.
const path = require('path');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');

const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(path.join(dataDir, 'payeelock.db'));
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS workspaces (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, country TEXT NOT NULL DEFAULT 'IN',
  mcp_token TEXT NOT NULL UNIQUE,
  cooling_off_hours INTEGER NOT NULL DEFAULT 0,
  first_payment_cap INTEGER NOT NULL DEFAULT 0,
  large_invoice_threshold INTEGER NOT NULL DEFAULT 0,
  invoice_window_days INTEGER NOT NULL DEFAULT 14,
  require_name_lookup INTEGER NOT NULL DEFAULT 1,
  network_opt_in INTEGER NOT NULL DEFAULT 0,
  policy_version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  pw_hash TEXT NOT NULL, pw_salt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memberships (
  user_id INTEGER NOT NULL REFERENCES users(id), workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
  role TEXT NOT NULL, PRIMARY KEY (user_id, workspace_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, workspace_id INTEGER, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vendors (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
  legal_name TEXT NOT NULL, trade_name TEXT, country TEXT NOT NULL DEFAULT 'IN',
  gstin TEXT, pan TEXT, gst_status TEXT DEFAULT 'UNCHECKED',
  email_domains TEXT, contact_name TEXT, contact_email TEXT, contact_phone TEXT,
  bank_account TEXT, bank_routing TEXT, bank_country TEXT, bank_account_name TEXT,
  bank_status TEXT NOT NULL DEFAULT 'NONE',
  bank_verified_at TEXT, release_at TEXT, first_payment_done INTEGER NOT NULL DEFAULT 0,
  created_by TEXT, created_at TEXT NOT NULL, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS employees (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, bank_account TEXT, bank_routing TEXT
);
CREATE TABLE IF NOT EXISTS invoices (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL,
  number TEXT, amount INTEGER NOT NULL, due_date TEXT, status TEXT NOT NULL DEFAULT 'OPEN'
);
CREATE TABLE IF NOT EXISTS change_requests (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL REFERENCES vendors(id),
  new_account TEXT NOT NULL, new_routing TEXT, new_bank_country TEXT, new_account_name TEXT, new_bank_name TEXT,
  sender_email TEXT, received_at TEXT, raw_email TEXT, raw_email_sha256 TEXT, claimed_reason TEXT,
  amount_mentioned INTEGER, source TEXT NOT NULL, requested_by TEXT NOT NULL,
  status TEXT NOT NULL, risk TEXT NOT NULL DEFAULT 'info', flags TEXT NOT NULL DEFAULT '[]',
  name_lookup TEXT NOT NULL DEFAULT 'NOT_DONE', name_lookup_name TEXT, name_lookup_by TEXT,
  decided_by TEXT, decided_at TEXT, decision_reason TEXT,
  created_at TEXT NOT NULL, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS callbacks (
  id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES change_requests(id),
  channel TEXT NOT NULL, contact_used TEXT NOT NULL, spoke_to TEXT, outcome TEXT NOT NULL,
  notes TEXT, logged_by TEXT NOT NULL, logged_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS confirm_links (
  id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES change_requests(id),
  token TEXT NOT NULL UNIQUE, sent_to TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL,
  responded_at TEXT, response TEXT, responder_name TEXT
);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, request_id INTEGER, vendor_id INTEGER,
  kind TEXT NOT NULL, body TEXT NOT NULL, author TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, workspace_id INTEGER, actor TEXT NOT NULL, actor_type TEXT NOT NULL,
  action TEXT NOT NULL, entity TEXT, entity_id INTEGER, detail TEXT, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS network_bad_accounts (
  hash TEXT NOT NULL, workspace_id INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (hash, workspace_id)
);
CREATE TABLE IF NOT EXISTS contact_changes (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL, changes TEXT NOT NULL,
  proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING', decided_by TEXT, decided_at TEXT
);
CREATE TABLE IF NOT EXISTS gate_checks (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER, account TEXT, amount INTEGER,
  decision TEXT NOT NULL, reasons TEXT NOT NULL, caller TEXT NOT NULL, at TEXT NOT NULL
);
`);

// Additive migrations so existing databases pick up new columns.
function addColumn(table, col, def) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`);
}
addColumn('workspaces', 'webhook_url', 'TEXT');
addColumn('workspaces', 'webhook_secret', 'TEXT');
addColumn('workspaces', 'digest_email', 'TEXT');
addColumn('workspaces', 'digest_last_sent', 'TEXT');
addColumn('workspaces', 'retention_days', 'INTEGER NOT NULL DEFAULT 0');
addColumn('workspaces', 'treaty_module', 'INTEGER NOT NULL DEFAULT 1');
addColumn('workspaces', 'plan', "TEXT NOT NULL DEFAULT 'free'");
addColumn('vendors', 'udyam', 'TEXT');
addColumn('vendors', 'msme_category', 'TEXT');
addColumn('vendors', 'abn', 'TEXT');
addColumn('vendors', 'einvoice_id', 'TEXT');
addColumn('vendors', 'gst_legal_name', 'TEXT');
addColumn('vendors', 'gst_checked_at', 'TEXT');
addColumn('vendors', 'gst_checked_by', 'TEXT');
addColumn('change_requests', 'einvoice_id', 'TEXT');
addColumn('invoices', 'invoice_date', 'TEXT');
addColumn('invoices', 'payment_terms_days', 'INTEGER');
addColumn('invoices', 'paid_at', 'TEXT');
addColumn('invoices', 'source', 'TEXT');
addColumn('invoices', 'created_by', 'TEXT');
addColumn('invoices', 'currency', "TEXT NOT NULL DEFAULT 'INR'");
// Safeguards (src/safeguards.js)
for (const [col, def] of [['contact_cooling_hours', 'INTEGER NOT NULL DEFAULT 24'], ['recheck_days', 'INTEGER NOT NULL DEFAULT 365'], ['dormant_days', 'INTEGER NOT NULL DEFAULT 180'],
  ['hold_overdue_recheck', 'INTEGER NOT NULL DEFAULT 0'], ['require_foreign_check', 'INTEGER NOT NULL DEFAULT 0'], ['benchmark_opt_in', 'INTEGER NOT NULL DEFAULT 0'], ['chase_hours', 'INTEGER NOT NULL DEFAULT 12'], ['second_approval_over', 'INTEGER NOT NULL DEFAULT 0'], ['approval_secret', 'TEXT'], ['last_supplier_review', 'TEXT']]) addColumn('workspaces', col, def);
for (const [col, def] of [['passcode_hash', 'TEXT'], ['passcode_salt', 'TEXT'], ['passcode_set_at', 'TEXT'], ['passcode_set_by', 'TEXT'], ['phone_usable_at', 'TEXT'], ['email_usable_at', 'TEXT'], ['contact_changed_at', 'TEXT'],
  ['last_rechecked_at', 'TEXT'], ['recheck_status', 'TEXT'], ['incorporated_on', 'TEXT']]) addColumn('vendors', col, def);
for (const [col, def] of [['account_opened_on', 'TEXT'], ['name_check_code', 'TEXT'], ['name_check_reference', 'TEXT'], ['block_withdrawn', 'INTEGER NOT NULL DEFAULT 0'], ['live_session_ruled_out', 'INTEGER NOT NULL DEFAULT 0'],
  ['first_approval_by', 'TEXT'], ['first_approval_at', 'TEXT'], ['chase_email', 'TEXT'], ['chase_token', 'TEXT'], ['chase_count', 'INTEGER NOT NULL DEFAULT 0'], ['chase_last_at', 'TEXT'], ['chase_answer', 'TEXT'], ['chase_answered_at', 'TEXT']]) addColumn('change_requests', col, def);
for (const [col, def] of [['started_by', 'TEXT'], ['passcode_checked', 'INTEGER NOT NULL DEFAULT 0'], ['challenges', 'TEXT']]) addColumn('callbacks', col, def);
for (const [col, def] of [['phone', 'TEXT'], ['email', 'TEXT']]) addColumn('employees', col, def);
addColumn('gate_checks', 'agent_id', 'TEXT');
for (const [col, def] of [['status', "TEXT NOT NULL DEFAULT 'ACTIVE'"], ['expires_at', 'TEXT'], ['added_by', 'TEXT'], ['basis', 'TEXT'], ['reason', 'TEXT'], ['request_id', 'INTEGER'], ['masked', 'TEXT']]) addColumn('network_bad_accounts', col, def);
db.exec("UPDATE network_bad_accounts SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', created_at, '+365 days') WHERE expires_at IS NULL");

db.exec(`
CREATE TABLE IF NOT EXISTS tax_documents (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL, doc_type TEXT NOT NULL,
  valid_from TEXT, valid_to TEXT, issuer TEXT, reference TEXT, treaty_rate_confirmed TEXT, notes TEXT,
  added_by TEXT NOT NULL, added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, workspace_id INTEGER, kind TEXT NOT NULL, to_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
  status TEXT NOT NULL, error TEXT, created_at TEXT NOT NULL, sent_at TEXT
);
CREATE TABLE IF NOT EXISTS network_confirmed (
  hash TEXT NOT NULL, gstin_hash TEXT NOT NULL, workspace_id INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (hash, gstin_hash, workspace_id)
);
CREATE TABLE IF NOT EXISTS name_checks (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, request_id INTEGER, provider TEXT NOT NULL, simulated INTEGER NOT NULL,
  result TEXT NOT NULL, name_returned TEXT, billable INTEGER NOT NULL, price_inr INTEGER NOT NULL, requested_by TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, event TEXT NOT NULL, url TEXT NOT NULL, status INTEGER, error TEXT, payload TEXT, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contact_checks (
  id INTEGER PRIMARY KEY, change_id INTEGER NOT NULL, channel TEXT NOT NULL, contact_used TEXT NOT NULL, outcome TEXT NOT NULL, spoke_to TEXT, logged_by TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_signals (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, kind TEXT NOT NULL, hash TEXT NOT NULL, masked TEXT NOT NULL, level TEXT NOT NULL, source TEXT NOT NULL, reference TEXT,
  expires_at TEXT NOT NULL, added_by TEXT NOT NULL, at TEXT NOT NULL, removed_at TEXT, removed_by TEXT, removed_reason TEXT
);
CREATE TABLE IF NOT EXISTS network_disputes (
  id INTEGER PRIMARY KEY, hash TEXT NOT NULL, workspace_id INTEGER NOT NULL, masked TEXT NOT NULL, contact_email TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN',
  created_at TEXT NOT NULL, decided_by TEXT, decided_at TEXT, decision_reason TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER, country TEXT NOT NULL, amount INTEGER NOT NULL DEFAULT 0, account TEXT, bank_code TEXT, payment_reference TEXT,
  money_sent INTEGER NOT NULL DEFAULT 0, paid_at TEXT, discovered_at TEXT NOT NULL, description TEXT NOT NULL, reported_by TEXT NOT NULL, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN', steps TEXT NOT NULL DEFAULT '{}', recall_requested_at TEXT, amount_recovered INTEGER NOT NULL DEFAULT 0, closed_by TEXT, closed_at TEXT, close_reason TEXT
);
CREATE TABLE IF NOT EXISTS agent_approvals (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL, account_hash TEXT NOT NULL, masked TEXT NOT NULL, max_amount INTEGER NOT NULL, agent_id TEXT NOT NULL,
  expires_at TEXT NOT NULL, signed_by TEXT NOT NULL, signed_at TEXT NOT NULL, seal TEXT NOT NULL, used_at TEXT, used_reference TEXT, used_amount INTEGER, revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS compliance_reviews (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, pack TEXT NOT NULL, reviewed_by TEXT NOT NULL, at TEXT NOT NULL, next_due TEXT NOT NULL, notes TEXT NOT NULL
);
`);

const now = () => new Date().toISOString();

function all(sql, ...p) { return db.prepare(sql).all(...p); }
function get(sql, ...p) { return db.prepare(sql).get(...p); }
function run(sql, ...p) { return db.prepare(sql).run(...p); }

function audit(workspaceId, actor, actorType, action, entity, entityId, detail) {
  run('INSERT INTO audit (workspace_id, actor, actor_type, action, entity, entity_id, detail, at) VALUES (?,?,?,?,?,?,?,?)',
    workspaceId, actor, actorType, action, entity || null, entityId || null, detail ? JSON.stringify(detail) : null, now());
}

module.exports = { db, all, get, run, now, audit };
