// Platform API: lets a payments platform (e.g. Volopay bill pay) embed PayeeLock.
//  - POST /api/v1/check-payee   -> ALLOW / HOLD / BLOCK before a vendor payout
//  - POST /api/v1/bank-changes  -> send a vendor-submitted bank change here instead of auto-updating it
//  - GET  /api/v1/bank-changes/:id
// Auth: "Authorization: Bearer <workspace token>". No approve endpoint, same as for Claude.
const express = require('express');
const { get } = require('./db');
const S = require('./service');
const G = require('./safeguards');

const api = express.Router();
api.use(express.json({ limit: '1mb' }));

api.use((req, res, next) => {
  if (req.method === 'GET' && req.path === '/spec') return next('router');
  const m = (req.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  const w = m && get('SELECT * FROM workspaces WHERE mcp_token = ?', m[1].trim());
  if (!w) return res.status(401).json({ error: 'Invalid or missing bearer token' });
  req.wsId = w.id;
  req.caller = `platform:${(req.get('x-caller') || 'api').slice(0, 40)}`;
  next();
});

const wrap = (fn) => (req, res) => {
  try { res.json(fn(req)); }
  catch (e) { if (e instanceof S.RuleError) return res.status(422).json({ error: e.message }); console.error(e); res.status(500).json({ error: 'Internal error' }); }
};

api.post('/check-payee', wrap((req) => S.gateCheck(req.wsId, req.body || {}, req.caller, 'platform')));

api.post('/bank-changes', wrap((req) => {
  const b = req.body || {};
  const v = S.findVendor(req.wsId, b.vendor);
  if (!v) throw new S.RuleError(`No supplier matching "${b.vendor}"`);
  const r = S.createChangeRequest(req.wsId, v.id, b, req.caller, 'platform', 'platform');
  return { request_id: r.id, status: r.status, risk: r.risk, flags: r.flags.map(f => f.code), still_needed: r.missing.map(m => m.code) };
}));

api.get('/bank-changes/:id', wrap((req) => {
  const r = S.getRequest(req.wsId, req.params.id);
  return { request_id: r.id, supplier: r.vendor.legal_name, status: r.status, risk: r.risk, flags: r.flags.map(f => f.code), still_needed: r.missing.map(m => m.code), decided_by: r.decided_by };
}));

api.post('/vendors', wrap((req) => {
  const b = req.body || {};
  const existing = (b.gstin && S.findVendor(req.wsId, b.gstin)) || S.findVendor(req.wsId, b.legal_name);
  if (existing && existing.legal_name.toLowerCase() === String(b.legal_name || '').toLowerCase()) return { vendor_id: existing.id, created: false, note: 'Exists. Contact and bank changes must go through the controlled flows.' };
  const r = S.registerVendor(req.wsId, b, req.caller, 'platform');
  return { vendor_id: r.vendor.id, created: true, bank_request_id: r.request ? r.request.id : null };
}));

api.post('/invoices', wrap((req) => {
  const b = req.body || {};
  const v = S.findVendor(req.wsId, b.vendor);
  if (!v) throw new S.RuleError(`No supplier matching "${b.vendor}"`);
  const r = require('./compliance').logInvoice(req.wsId, v, b, req.caller, 'platform');
  const gate = S.gateCheck(req.wsId, { vendor: v.id, amount: b.amount }, req.caller, 'platform');
  return { invoice_id: r.id, duplicate: r.duplicate, gate: gate.decision };
}));

// A bank or data partner can send warnings here. They can only tighten the gate, never loosen it.
api.post('/risk-signals', wrap((req) => ({ signal_id: G.addSignal(req.wsId, req.body || {}, req.caller, 'platform') })));
const fraudOut = (i) => ({ report: `FR-${i.id}`, id: i.id, status: i.status, steps: i.steps, recall_letter: i.recall_letter });
api.post('/fraud-reports', wrap((req) => fraudOut(G.reportFraud(req.wsId, req.body || {}, req.caller, 'platform'))));
api.get('/fraud-reports/:id', wrap((req) => fraudOut(G.incident(req.wsId, req.params.id))));

module.exports = { api };
