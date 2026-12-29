// HTML helpers. Server-rendered pages, no front-end framework, everything escaped.

function esc(v) {
  if (v === null || v === undefined) return '';
  return String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const inr = (n) => (n === null || n === undefined || n === '' ? '' : `₹${Number(n).toLocaleString('en-IN')}`);
const when = (iso) => (iso ? new Date(iso).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', dateStyle: 'medium', timeStyle: 'short' }) : '');

function badge(text, kind) {
  return `<span class="badge b-${esc(kind || String(text).toLowerCase())}">${esc(text)}</span>`;
}
const statusBadge = (s) => badge(s, { HOLD: 'hold', BLOCKED: 'block', REJECTED: 'muted', APPROVED: 'allow', VERIFIED: 'allow', NONE: 'muted', COOLING_OFF: 'hold' }[s] || 'muted');
const decisionBadge = (d) => badge(d, { ALLOW: 'allow', HOLD: 'hold', BLOCK: 'block' }[d]);
const riskBadge = (r) => badge(`risk: ${r}`, { critical: 'block', high: 'block', medium: 'hold', low: 'muted', info: 'muted' }[r]);
const sourceBadge = (s) => (s === 'claude' ? badge('via Claude', 'claude') : badge('via web', 'muted'));

const CSS = `
:root{--bg:#f6f7f9;--card:#fff;--ink:#14181f;--muted:#5b6472;--line:#e3e6eb;--brand:#1f3a5f;--brand2:#2d5b8c;
--allow:#0f7a43;--allowbg:#e4f5ec;--hold:#9a5b00;--holdbg:#fff2d9;--block:#b3261e;--blockbg:#fde7e5;--claude:#6b4fbb;--claudebg:#efeafb}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;background:var(--bg);color:var(--ink)}
a{color:var(--brand2);text-decoration:none}a:hover{text-decoration:underline}
header.top{background:var(--brand);color:#fff;display:flex;align-items:center;gap:16px;padding:10px 20px;min-height:56px}
header.top .logo{font-weight:700;font-size:18px;letter-spacing:.2px;color:#fff}header.top .logo span{opacity:.7;font-weight:500}
header.top nav{display:flex;gap:4px;flex:1;flex-wrap:wrap}header.top nav a{color:#dfe7f2;padding:5px 7px;border-radius:6px;font-size:13px}
header.top nav a.on,header.top nav a:hover{background:rgba(255,255,255,.12);color:#fff;text-decoration:none}
header.top .me{font-size:13px;color:#dfe7f2;display:flex;gap:10px;align-items:center}
header.top select{font-size:13px;padding:3px 6px;border-radius:6px;border:0}
main{max-width:1180px;margin:24px auto;padding:0 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:0 0 12px}h3{font-size:15px;margin:16px 0 8px}
.sub{color:var(--muted);margin:0 0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:18px}
.grid{display:grid;gap:18px}.g2{grid-template-columns:1fr 1fr}.g3{grid-template-columns:repeat(3,1fr)}.g4{grid-template-columns:repeat(4,1fr)}
@media(max-width:900px){.g2,.g3,.g4{grid-template-columns:1fr}}
.kpi{font-size:28px;font-weight:700}.kpi small{display:block;font-size:13px;font-weight:500;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.4px;color:var(--muted);font-weight:600}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.b-allow{background:var(--allowbg);color:var(--allow)}.b-hold{background:var(--holdbg);color:var(--hold)}.b-block{background:var(--blockbg);color:var(--block)}
.b-muted{background:#eef0f3;color:var(--muted)}.b-claude{background:var(--claudebg);color:var(--claude)}
.flag{border-left:4px solid var(--hold);background:#fffaf0;padding:8px 12px;border-radius:6px;margin:6px 0}
.flag.high,.flag.critical{border-color:var(--block);background:#fff6f5}.flag.low,.flag.info{border-color:#9aa3af;background:#f7f8fa}
.flag code{font-size:12px;font-weight:700}
.need{border-left:4px solid var(--brand2);background:#f1f6fc;padding:8px 12px;border-radius:6px;margin:6px 0}
form.inline{display:inline}label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}
input,select,textarea{width:100%;padding:8px 10px;border:1px solid #cfd5dd;border-radius:7px;font:inherit;background:#fff}
textarea{min-height:90px}.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
button,.btn{display:inline-block;background:var(--brand2);color:#fff;border:0;border-radius:7px;padding:8px 14px;font:inherit;font-weight:600;cursor:pointer}
button.secondary,.btn.secondary{background:#e9edf2;color:var(--ink)}button.danger{background:var(--block)}button.ok{background:var(--allow)}
button:disabled{opacity:.45;cursor:not-allowed}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:16px}.msg.err{background:var(--blockbg);color:var(--block)}.msg.ok{background:var(--allowbg);color:var(--allow)}
.mono{word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}.muted{color:var(--muted)}.small{font-size:13px}
pre.email{white-space:pre-wrap;background:#fbfbfc;border:1px dashed #cfd5dd;padding:12px;border-radius:8px;font-size:13px;max-height:320px;overflow:auto}
.note{background:var(--claudebg);border-radius:8px;padding:10px 12px;margin:8px 0;white-space:pre-wrap;font-size:14px}
.note.human{background:#f1f3f6}.timeline li{margin:6px 0}.right{text-align:right}.sp{display:flex;justify-content:space-between;align-items:center;gap:10px}
.gate{font-size:34px;font-weight:800}.pill{display:inline-block;background:#eef0f3;border-radius:6px;padding:2px 6px;font-size:12px}
.callout{background:#f1f6fc;border:1px solid #d3e2f3;border-radius:10px;padding:14px 16px}
.login{max-width:420px;margin:60px auto}
@media print{header.top,.noprint{display:none}body{background:#fff}.card{border:0;padding:0}}
`;

const HI = {
  Dashboard: 'डैशबोर्ड', 'All clients': 'सभी क्लाइंट', 'Bank changes': 'बैंक बदलाव', Suppliers: 'सप्लायर', Invoices: 'इनवॉइस', 'Tax papers': 'टैक्स कागज़ात',
  'Pay gate': 'भुगतान जाँच', 'Payment file': 'भुगतान फ़ाइल', Digest: 'साप्ताहिक सार', Reports: 'ऑडिट रिपोर्ट', 'Audit log': 'ऑडिट लॉग', Policy: 'नीति', Safeguards: 'सुरक्षा उपाय',
  'Connect Claude': 'Claude जोड़ें', Plans: 'प्लान', Outbox: 'आउटबॉक्स', Metrics: 'मेट्रिक्स', 'Log out': 'लॉग आउट',
  'Red flags (fixed rules)': 'चेतावनियाँ (तय नियम)', 'Before anyone can approve': 'मंज़ूरी से पहले ज़रूरी', 'Requested change': 'माँगा गया बदलाव',
  '1 · Bank name look-up': '1 · बैंक नाम जाँच', '2 · Confirm with the real supplier': '2 · असली सप्लायर से पुष्टि करें', '3 · Decision': '3 · निर्णय', Notes: 'नोट्स',
  'Needs action': 'कार्रवाई ज़रूरी', 'Payments at risk this week': 'इस हफ़्ते जोखिम वाले भुगतान', 'Recent activity': 'हाल की गतिविधि',
  'bank changes on hold': 'रोके गए बैंक बदलाव', 'blocked as fraud, last 7 days': 'धोखाधड़ी के कारण रोके गए (7 दिन)', 'Approve change': 'बदलाव मंज़ूर करें', 'Reject': 'अस्वीकार करें',
  'Block as suspected fraud': 'संदिग्ध धोखाधड़ी: ब्लॉक करें', 'Log callback': 'कॉलबैक दर्ज करें',
};
function t(lang, text) { return lang === 'hi' && HI[text] ? HI[text] : text; }

function layout({ title, user, workspaces, ws, active, body, flash, lang }) {
  const nav = [
    ['/', 'Dashboard', 'home'], ...((workspaces || []).length > 1 ? [['/firm', 'All clients', 'firm']] : []),
    ['/requests', 'Bank changes', 'requests'], ['/vendors', 'Suppliers', 'vendors'], ['/invoices', 'Invoices', 'invoices'], ['/tax', 'Tax papers', 'tax'],
    ['/gate', 'Pay gate', 'gate'], ['/screen', 'Payment file', 'screen'], ['/safeguards', 'Safeguards', 'safeguards'], ['/digest', 'Digest', 'digest'], ['/reports', 'Reports', 'reports'],
    ['/activity', 'Audit log', 'activity'], ['/outbox', 'Outbox', 'outbox'], ['/settings', 'Policy', 'settings'], ['/connect', 'Connect Claude', 'connect'],
    ['/pricing', 'Plans', 'pricing'], ['/metrics', 'Metrics', 'metrics'],
  ];
  const head = user ? `<header class="top"><a class="logo" href="/">PayeeLock</a>
    <nav>${nav.map(([h, l, k]) => `<a href="${h}" class="${active === k ? 'on' : ''}">${t(lang, l)}</a>`).join('')}</nav>
    <div class="me">
      ${workspaces && workspaces.length > 1 ? `<form method="post" action="/switch" class="inline"><select name="workspace_id" onchange="this.form.submit()">${workspaces.map(w => `<option value="${w.id}" ${w.id === ws.id ? 'selected' : ''}>${esc(w.name)}</option>`).join('')}</select></form>` : `<span>${esc(ws ? ws.name : '')}</span>`}
      <span>${esc(user.name)} · ${esc(user.role)}</span>
      <a href="/lang/${lang === 'hi' ? 'en' : 'hi'}" style="color:#dfe7f2">${lang === 'hi' ? 'English' : 'हिन्दी'}</a>
      <form method="post" action="/logout" class="inline"><button class="secondary" style="padding:4px 10px">${t(lang, 'Log out')}</button></form>
    </div></header>` : '';
  const f = flash ? `<div class="msg ${flash.type === 'err' ? 'err' : 'ok'}">${esc(flash.text)}</div>` : '';
  return `<!doctype html><html lang="${lang === 'hi' ? 'hi' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · PayeeLock</title><style>${CSS}</style></head><body>${head}<main>${f}${body}</main></body></html>`;
}

module.exports = { t, esc, inr, when, badge, statusBadge, decisionBadge, riskBadge, sourceBadge, layout };
