// Fixed compliance rules around supplier payments (no AI, no tax advice: people confirm rates).
//  - Tax-residency papers for foreign suppliers (TreatyDesk module) and withholding-tax deadlines.
//  - India MSME 45-day rule (MSMED Act s.15 / Income-tax s.43B(h)), GST 180-day input-credit rule.
//  - Australia no-ABN withholding.
const { all, get, run, now, audit } = require('./db');
const R = require('./rules');

const DOC_TYPES = {
  TRC: 'Tax Residency Certificate / Certificate of Residence',
  FORM_10F: 'India Form 10F (Form 41 from 1 Apr 2026)',
  DGT: 'Indonesia DGT form',
  BIR_0901: 'Philippines BIR Form 0901',
  COR_SG: 'Certificate of Residence for IRAS',
};

// What each payer country expects before applying a treaty rate. Sources in README (from the research reports).
const PAYER_RULES = {
  IN: { required: ['TRC', 'FORM_10F'], period: 'financial_year', default_note: 'Without valid TRC + Form 10F (and PAN or Rule 37BC details), the full domestic rate applies; s.206AA can force 20%.' },
  SG: { required: ['TRC'], period: 'calendar_year', default_note: 'Without a Certificate of Residence for the year, the domestic withholding rate applies.' },
  ID: { required: ['DGT'], period: 'max_12_months', default_note: 'Without a valid DGT form held by the time tax is due, PPh 26 at 20% applies. DGT forms are valid for at most 12 months (PMK 112/2025).' },
  PH: { required: ['BIR_0901', 'TRC'], period: 'before_first_payment', default_note: 'BIR Form 0901 and TRC are needed before the first payment (RMO 14-2021).' },
};

const ymd = (d) => d.toISOString().slice(0, 10);
function addMonths(d, m, day) { return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + m, day)); }
function lastDayOfMonth(y, m) { return new Date(Date.UTC(y, m + 1, 0)); }

// Withholding-tax filing / payment deadlines for a payment made on `date` by a payer in `country`.
function whtDeadlines(country, date) {
  const d = new Date(date || Date.now());
  switch (country) {
    case 'SG': return [{ what: 'File and pay withholding tax (IRAS)', due: ymd(addMonths(d, 2, 15)), source: 'IRAS: 15th of the second month after payment; late penalty 5% then 1%/month up to 15%' }];
    case 'ID': return [{ what: 'Pay PPh 26', due: ymd(addMonths(d, 1, 10)), source: 'Pay by the 10th of the next month' }, { what: 'Report PPh 26', due: ymd(addMonths(d, 1, 20)), source: 'Report by the 20th of the next month' }];
    case 'PH': return [{ what: 'Request for confirmation of treaty relief (BIR ITAD)', due: ymd(lastDayOfMonth(d.getUTCFullYear() + 1, 3)), source: 'RMO 14-2021: last day of the 4th month after the close of the taxable year' }];
    case 'IN': {
      const mar = d.getUTCMonth() === 2;
      return [{ what: 'Deposit TDS on payment to non-resident', due: mar ? `${d.getUTCFullYear()}-04-30` : ymd(addMonths(d, 1, 7)), source: '7th of next month (30 April for March) under the Income-tax rules; verify against the 2026 Rules' }];
    }
    default: return [];
  }
}

function docValidOn(doc, date, payerCountry) {
  const day = (date || ymd(new Date())).slice(0, 10);
  if (doc.valid_from && day < doc.valid_from) return false;
  if (doc.valid_to && day > doc.valid_to) return false;
  if (payerCountry === 'ID' && doc.doc_type === 'DGT' && doc.valid_from && doc.valid_to) {
    const months = (new Date(doc.valid_to) - new Date(doc.valid_from)) / (30.44 * 86400000);
    if (months > 12.1) return false;
  }
  return true;
}

function treatyStatus(ws, vendor, paymentDate) {
  const w = get('SELECT * FROM workspaces WHERE id = ?', ws);
  const payer = (w.country || 'IN').toUpperCase();
  const foreign = (vendor.country || payer).toUpperCase() !== payer;
  const rules = PAYER_RULES[payer];
  if (!foreign || !rules || !w.treaty_module) return { applies: false };
  const day = (paymentDate || ymd(new Date())).slice(0, 10);
  const docs = all('SELECT * FROM tax_documents WHERE vendor_id = ? ORDER BY valid_to DESC', vendor.id);
  const missing = [], expired = [], valid = [];
  for (const type of rules.required) {
    const ofType = docs.filter(d => d.doc_type === type || (type === 'TRC' && d.doc_type === 'COR_SG'));
    const ok = ofType.find(d => docValidOn(d, day, payer));
    if (ok) valid.push({ type, valid_to: ok.valid_to, rate: ok.treaty_rate_confirmed });
    else if (ofType.length) expired.push({ type, valid_to: ofType[0].valid_to });
    else missing.push({ type });
  }
  return { applies: true, payer_country: payer, supplier_country: vendor.country, payment_date: day, valid, missing, expired,
    ok: !missing.length && !expired.length, default_note: rules.default_note, deadlines: whtDeadlines(payer, day) };
}

function expiringDocs(ws, days) {
  const horizon = ymd(new Date(Date.now() + (days || 60) * 86400000));
  return all(`SELECT d.*, v.legal_name FROM tax_documents d JOIN vendors v ON v.id = d.vendor_id WHERE d.workspace_id = ? AND d.valid_to IS NOT NULL AND d.valid_to <= ? ORDER BY d.valid_to`, ws, horizon);
}

function addTaxDocument(ws, vendorId, data, actor, actorType) {
  const type = String(data.doc_type || '').toUpperCase();
  if (!DOC_TYPES[type]) throw new Error(`doc_type must be one of ${Object.keys(DOC_TYPES).join(', ')}`);
  const info = run('INSERT INTO tax_documents (workspace_id, vendor_id, doc_type, valid_from, valid_to, issuer, reference, treaty_rate_confirmed, notes, added_by, added_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
    ws, vendorId, type, data.valid_from || null, data.valid_to || null, data.issuer || null, data.reference || null, data.treaty_rate_confirmed || null, data.notes || null, actor, now());
  audit(ws, actor, actorType, 'tax_doc.added', 'vendor', vendorId, { type, valid_to: data.valid_to });
  return Number(info.lastInsertRowid);
}

// ---------- Invoice deadlines ----------
function invoiceFlags(inv, vendor, wsCountry) {
  const flags = [];
  const today = ymd(new Date());
  if (inv.status === 'OPEN' && inv.invoice_date) {
    const msme = vendor.udyam && ['MICRO', 'SMALL'].includes((vendor.msme_category || '').toUpperCase());
    if (wsCountry === 'IN' && msme) {
      const terms = Math.min(inv.payment_terms_days || 15, 45);
      const legal = ymd(new Date(new Date(inv.invoice_date).getTime() + terms * 86400000));
      const left = Math.round((new Date(legal) - new Date(today)) / 86400000);
      flags.push({ code: left < 0 ? 'MSME_OVERDUE' : 'MSME_DEADLINE', severity: left < 0 ? 'high' : left <= 7 ? 'medium' : 'info', due: legal,
        message: `${vendor.msme_category} enterprise: pay by ${legal} (${terms}-day limit, MSMED Act s.15). ${left < 0 ? `${-left} days late: compound interest at 3× the RBI bank rate (s.16), and the expense is not deductible under s.43B(h) until paid.` : `${left} days left.`}` });
    }
    if (wsCountry === 'IN' && (vendor.country || 'IN') === 'IN') {
      const itc = ymd(new Date(new Date(inv.invoice_date).getTime() + 180 * 86400000));
      const left = Math.round((new Date(itc) - new Date(today)) / 86400000);
      if (left <= 30) flags.push({ code: left < 0 ? 'GST_ITC_180_PASSED' : 'GST_ITC_180_SOON', severity: left < 0 ? 'high' : 'medium', due: itc,
        message: left < 0 ? `Unpaid ${-left} days past 180 days: GST input credit must be reversed with interest (CGST s.16(2), second proviso).` : `Pay by ${itc} to keep the GST input credit (180-day rule).` });
    }
  }
  if (wsCountry === 'AU' && (vendor.country || '') === 'AU' && !R.abnValid(vendor.abn)) {
    flags.push({ code: 'AU_NO_ABN', severity: 'high', message: 'Supplier has not quoted a valid ABN: withhold 47% and pay it to the ATO, unless the payment is A$75 or less (ex GST).' });
  }
  return flags;
}

function logInvoice(ws, vendor, data, actor, actorType) {
  if (!data.amount) throw new Error('amount is required');
  const dup = data.number && get('SELECT id FROM invoices WHERE vendor_id = ? AND number = ?', vendor.id, data.number);
  if (dup) return { id: dup.id, duplicate: true };
  const info = run('INSERT INTO invoices (workspace_id, vendor_id, number, amount, invoice_date, due_date, payment_terms_days, currency, status, source, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
    ws, vendor.id, data.number || null, Math.round(Number(data.amount)), data.invoice_date || null, data.due_date || null, data.payment_terms_days || null, (data.currency || 'INR').toUpperCase(), 'OPEN', actorType, actor);
  const id = Number(info.lastInsertRowid);
  audit(ws, actor, actorType, 'invoice.logged', 'vendor', vendor.id, { invoice: data.number, amount: data.amount });
  return { id, duplicate: false };
}

module.exports = { DOC_TYPES, PAYER_RULES, treatyStatus, whtDeadlines, expiringDocs, addTaxDocument, invoiceFlags, logInvoice };
