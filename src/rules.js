// PayeeLock rules engine.
// Every check here is a fixed, deterministic rule. There is no AI in this file
// or anywhere in the app: the customer's own Claude does the reading and writing
// and sends the results in through MCP.

const crypto = require('crypto');

const FREE_MAIL = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.in', 'outlook.com', 'hotmail.com',
  'live.com', 'rediffmail.com', 'icloud.com', 'proton.me', 'protonmail.com', 'aol.com',
  'zoho.com', 'yandex.com', 'mail.com', 'gmx.com', 'qq.com', '163.com', '126.com',
]);

// Phrases fraudsters use to push a fast payment to new details.
const LURE_PHRASES = [
  'urgent', 'immediately', 'today itself', 'asap', 'discount', 'early payment',
  'payment failed', 'payment rejected', 'payment returned', 're-send', 'resend',
  'account under audit', 'account is under audit', 'old account is closed',
  'old account closed', 'do not use the old account', 'confidential', 'keep this between',
  'new bank details', 'updated bank details', 'change of bank', 'bank details have changed',
];

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function levenshtein(a, b) {
  a = a || ''; b = b || '';
  const m = a.length, n = b.length;
  if (!m) return n; if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}

function emailDomain(email) {
  if (!email || !email.includes('@')) return '';
  return email.split('@').pop().trim().toLowerCase();
}

function splitDomains(s) {
  return (s || '').split(/[,\s]+/).map(d => d.trim().toLowerCase().replace(/^@/, '')).filter(Boolean);
}

function normAccount(acct) {
  return (acct || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function normName(name) {
  return (name || '').toUpperCase()
    .replace(/\b(PRIVATE|PVT|LIMITED|LTD|LLP|INC|CO|COMPANY|CORP|CORPORATION|M\/S|MS|THE|AND|&)\b/g, ' ')
    .replace(/[^A-Z0-9 ]/g, ' ')
    .replace(/\s+/g, ' ').trim();
}

// Share of name tokens in common (0..1). Deterministic string comparison.
function nameSimilarity(a, b) {
  const ta = new Set(normName(a).split(' ').filter(Boolean));
  const tb = new Set(normName(b).split(' ').filter(Boolean));
  if (!ta.size || !tb.size) return 0;
  let common = 0;
  for (const t of ta) if (tb.has(t)) common++;
  return common / Math.min(ta.size, tb.size);
}

// GSTIN format + checksum (public algorithm used by the GST system).
const GST_CHARS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
function gstinCheckChar(first14) {
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    const v = GST_CHARS.indexOf(first14[i]);
    if (v < 0) return null;
    const prod = v * (i % 2 === 0 ? 1 : 2);
    sum += Math.floor(prod / 36) + (prod % 36);
  }
  return GST_CHARS[(36 - (sum % 36)) % 36];
}
function gstinValid(gstin) {
  const g = (gstin || '').toUpperCase().trim();
  if (!/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(g)) return false;
  return gstinCheckChar(g.slice(0, 14)) === g[14];
}
function ifscValid(ifsc) {
  return /^[A-Z]{4}0[A-Z0-9]{6}$/.test((ifsc || '').toUpperCase().trim());
}

// One-way hash of the account number only, so the shared signal works whatever bank code is quoted.
function panValid(pan) { return /^[A-Z]{3}[ABCFGHLJPTK][A-Z][0-9]{4}[A-Z]$/.test((pan || '').toUpperCase().trim()); }
// Characters 3-12 of a GSTIN are the holder's PAN.
function panMatchesGstin(pan, gstin) { return !pan || !gstin || (gstin || '').toUpperCase().slice(2, 12) === (pan || '').toUpperCase().trim(); }
function udyamValid(u) { return /^UDYAM-[A-Z]{2}-[0-9]{2}-[0-9]{7}$/.test((u || '').toUpperCase().trim()); }
// Australian Business Number checksum (ATO published algorithm).
function abnValid(abn) {
  const d = (abn || '').replace(/\s/g, '');
  if (!/^\d{11}$/.test(d)) return false;
  const w = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
  const digits = d.split('').map(Number); digits[0] -= 1;
  return digits.reduce((s, x, i) => s + x * w[i], 0) % 89 === 0;
}
function gstinHash(gstin) {
  const salt = process.env.NETWORK_SALT || 'payeelock-network-v1';
  return crypto.createHash('sha256').update(`${salt}|gstin|${(gstin || '').toUpperCase().trim()}`).digest('hex');
}

function accountHash(account) {
  const salt = process.env.NETWORK_SALT || 'payeelock-network-v1';
  return crypto.createHash('sha256').update(`${salt}|${normAccount(account)}`).digest('hex');
}

function flag(code, severity, message) {
  return { code, severity, message };
}

/**
 * Evaluate a bank-change request against fixed rules.
 * ctx = { vendor, request, policy, openInvoices, otherVendorsWithAccount, employeesWithAccount,
 *         knownBadLocal, knownBadNetwork }
 */
function evaluateChange(ctx) {
  const { vendor, request, policy } = ctx;
  const flags = [];
  const onFile = splitDomains(vendor.email_domains);
  const senderDomain = emailDomain(request.sender_email);

  if (senderDomain) {
    if (FREE_MAIL.has(senderDomain)) {
      flags.push(flag('FREE_MAIL_SENDER', 'medium', `Sent from a free email service (${senderDomain}), not the supplier's company domain.`));
    } else if (onFile.length && !onFile.includes(senderDomain)) {
      const closest = onFile.map(d => ({ d, dist: levenshtein(senderDomain, d) })).sort((x, y) => x.dist - y.dist)[0];
      if (closest && closest.dist <= 2) {
        flags.push(flag('LOOKALIKE_DOMAIN', 'high', `Sender domain "${senderDomain}" is ${closest.dist} character(s) away from the domain on file "${closest.d}".`));
      } else {
        flags.push(flag('UNKNOWN_SENDER_DOMAIN', 'medium', `Sender domain "${senderDomain}" is not one of the supplier's domains on file (${onFile.join(', ')}).`));
      }
    }
  } else {
    flags.push(flag('NO_SENDER_RECORDED', 'low', 'No sender email recorded for this request.'));
  }

  // RBI moved Indian banks to the .bank.in domain (deadline 31 Oct 2025). A "bank" sender on another domain is suspicious.
  if (senderDomain && /bank/.test(senderDomain) && !senderDomain.endsWith('.bank.in') && (vendor.country || '').toUpperCase() === 'IN') {
    flags.push(flag('BANK_SENDER_NOT_BANK_IN', 'medium', `Sender "${senderDomain}" looks like a bank but is not on the .bank.in domain Indian banks now use.`));
  }

  const newCountry = (request.new_bank_country || '').toUpperCase();
  const vendorCountry = (vendor.country || '').toUpperCase();
  if (newCountry && vendorCountry && newCountry !== vendorCountry) {
    flags.push(flag('BANK_COUNTRY_MISMATCH', 'high', `New bank is in ${newCountry}, but the supplier is registered in ${vendorCountry}.`));
  }
  const oldCountry = (vendor.bank_country || '').toUpperCase();
  if (newCountry && oldCountry && newCountry !== oldCountry && newCountry === vendorCountry) {
    flags.push(flag('BANK_COUNTRY_CHANGED', 'medium', `Bank country changes from ${oldCountry} to ${newCountry}.`));
  }

  if (request.new_account_name) {
    const sim = Math.max(nameSimilarity(request.new_account_name, vendor.legal_name), nameSimilarity(request.new_account_name, vendor.trade_name || ''));
    if (sim < 0.5) {
      flags.push(flag('ACCOUNT_NAME_MISMATCH', 'high', `Account holder name "${request.new_account_name}" does not match the legal name "${vendor.legal_name}".`));
    }
  } else {
    flags.push(flag('ACCOUNT_NAME_MISSING', 'medium', 'The request does not state the account holder name.'));
  }

  const text = `${request.raw_email || ''} ${request.claimed_reason || ''}`.toLowerCase();
  const lures = LURE_PHRASES.filter(p => text.includes(p));
  if (lures.length) {
    flags.push(flag('PRESSURE_OR_LURE_WORDING', 'medium', `Message contains pressure or lure wording: ${lures.slice(0, 5).map(l => `"${l}"`).join(', ')}.`));
  }

  if (policy.large_invoice_threshold > 0 && ctx.openInvoices && ctx.openInvoices.length) {
    const big = ctx.openInvoices.filter(i => i.amount >= policy.large_invoice_threshold);
    if (big.length) {
      const total = big.reduce((s, i) => s + i.amount, 0);
      flags.push(flag('CHANGE_NEAR_LARGE_INVOICE', 'medium', `${big.length} open invoice(s) worth ₹${total.toLocaleString('en-IN')} due within ${policy.invoice_window_days} days of this change.`));
    }
  }

  if (ctx.otherVendorsWithAccount && ctx.otherVendorsWithAccount.length) {
    flags.push(flag('DUPLICATE_ACCOUNT_OTHER_VENDOR', 'high', `This account is already on file for another supplier: ${ctx.otherVendorsWithAccount.map(v => v.legal_name).join(', ')}.`));
  }
  if (ctx.employeesWithAccount && ctx.employeesWithAccount.length) {
    flags.push(flag('EMPLOYEE_ACCOUNT_MATCH', 'critical', `This account matches an employee's reimbursement account (${ctx.employeesWithAccount.map(e => e.name).join(', ')}).`));
  }
  if (ctx.knownBadLocal) {
    flags.push(flag('KNOWN_BAD_ACCOUNT', 'critical', 'This account was previously blocked as fraudulent in your workspace.'));
  }
  if (ctx.knownBadNetwork) {
    flags.push(flag('KNOWN_BAD_ACCOUNT_NETWORK', 'critical', `Another PayeeLock customer blocked this account as fraudulent (${ctx.knownBadNetwork} report(s)). Shared as a one-way hash only.`));
  }

  if (vendorCountry === 'IN' && newCountry === 'IN' && request.new_routing && !ifscValid(request.new_routing)) {
    flags.push(flag('IFSC_INVALID', 'medium', `"${request.new_routing}" is not a valid IFSC format.`));
  }
  if (vendor.gstin && !gstinValid(vendor.gstin)) {
    flags.push(flag('GSTIN_INVALID', 'medium', `Supplier GSTIN "${vendor.gstin}" fails the GSTIN format/checksum test.`));
  }
  if (vendor.pan && !panValid(vendor.pan)) flags.push(flag('PAN_INVALID', 'low', `PAN "${vendor.pan}" is not a valid PAN format.`));
  if (vendor.pan && vendor.gstin && !panMatchesGstin(vendor.pan, vendor.gstin)) flags.push(flag('PAN_GSTIN_MISMATCH', 'medium', `PAN ${vendor.pan} does not match the PAN inside GSTIN ${vendor.gstin}.`));
  if (vendor.gst_legal_name && request.new_account_name && nameSimilarity(request.new_account_name, vendor.gst_legal_name) < 0.5) {
    flags.push(flag('ACCOUNT_NAME_NOT_GST_NAME', 'high', `Account holder "${request.new_account_name}" differs from the GST-registered legal name "${vendor.gst_legal_name}".`));
  }
  if (request.einvoice_id && vendor.einvoice_id && request.einvoice_id.trim().toUpperCase() !== vendor.einvoice_id.trim().toUpperCase()) {
    flags.push(flag('EINVOICE_SENDER_MISMATCH', 'high', `E-invoice sender ID "${request.einvoice_id}" does not match the supplier's ID on file "${vendor.einvoice_id}".`));
  }
  if (ctx.confirmedElsewhere) {
    flags.push(flag('SUPPLIER_CONFIRMED_ELSEWHERE', 'info', `This supplier confirmed this account to ${ctx.confirmedElsewhere} other PayeeLock customer(s). Positive signal only; still verify.`));
  }
  if (['CANCELLED', 'SUSPENDED'].includes((vendor.gst_status || '').toUpperCase())) {
    flags.push(flag('GSTIN_INACTIVE', 'high', `GST portal status recorded as ${vendor.gst_status}.`));
  }

  // Contact, age and outside-intelligence signals.
  if (ctx.contactRecentlyChanged) flags.push(flag('CONTACT_RECENTLY_CHANGED', 'high', `The supplier's phone or email on file was changed on ${ctx.contactRecentlyChanged.slice(0, 10)}, shortly before this request. Fraudsters often change the contact first.`));
  if (ctx.contactChangePending) flags.push(flag('CONTACT_CHANGE_PENDING', 'high', 'A change to this supplier\'s phone or email is also waiting for approval.'));
  if (ctx.verificationFailed) flags.push(flag('VERIFICATION_FAILED', 'high', 'Someone gave a wrong passcode or a wrong answer on a callback for this request.'));
  if (ctx.accountSignal) flags.push(flag('RECEIVING_ACCOUNT_RISK', { MEDIUM: 'medium', HIGH: 'high', VERY_HIGH: 'critical' }[ctx.accountSignal.level], `${ctx.accountSignal.source} rates this account ${ctx.accountSignal.level.replace('_', ' ')} risk.`));
  if (ctx.phoneSignal) flags.push(flag('PHONE_ON_FILE_RISK', ctx.phoneSignal.level === 'MEDIUM' ? 'medium' : 'high', `${ctx.phoneSignal.source} rates the phone number on file ${ctx.phoneSignal.level.replace('_', ' ')} risk. A call to it is weaker proof.`));
  const ageDays = (d) => (d && !isNaN(new Date(d)) ? (Date.now() - new Date(d)) / 86400000 : null);
  const acctAge = ageDays(request.account_opened_on), firmAge = ageDays(vendor.incorporated_on);
  if (acctAge !== null && acctAge < 90) flags.push(flag('ACCOUNT_RECENTLY_OPENED', 'medium', `The new account was opened on ${request.account_opened_on}, less than 90 days ago. New accounts are not yet on any blocklist.`));
  if (firmAge !== null && firmAge < 180) flags.push(flag('COMPANY_RECENTLY_FORMED', 'medium', `The supplier was formed on ${vendor.incorporated_on}, less than 180 days ago. Check that it is not a shell company.`));

  const risk = flags.reduce((r, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[r] ? f.severity : r), 'info');
  return { flags, risk };
}

module.exports = {
  levenshtein, emailDomain, splitDomains, normAccount, normName, nameSimilarity,
  gstinValid, gstinCheckChar, ifscValid, accountHash, gstinHash, panValid, panMatchesGstin, udyamValid, abnValid, evaluateChange, SEVERITY_RANK, FREE_MAIL,
};
