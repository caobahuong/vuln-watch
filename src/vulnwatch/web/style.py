"""CSS and the little JavaScript of the web UI. No external assets (the CSP forbids them)."""

STYLE = """
:root{color-scheme:light dark;--bg:#f5f6fa;--card:#fff;--text:#0f172a;--muted:#64748b;
 --line:#e5e8ef;--field:#fff;--accent:#4f46e5;--accent-hover:#4338ca;--accent-soft:#4f46e514;
 --danger:#dc2626;--good:#16a34a;--shadow:0 1px 2px #0f172a0a,0 1px 3px #0f172a0f;
 --bar:#0b1020;--bar-text:#e2e8f0;--bar-muted:#94a3b8;--head:#f8fafc}
@media(prefers-color-scheme:dark){:root{--bg:#0b0f19;--card:#131826;--text:#e5e9f2;
 --muted:#8b95a9;--line:#232b3d;--field:#0e1320;--accent:#818cf8;--accent-hover:#a5b4fc;
 --accent-soft:#818cf81f;--danger:#f87171;--good:#4ade80;--shadow:none;--bar:#070a12;
 --head:#10151f}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
 font:14px/1.55 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
 -webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1080px;margin:0 auto;padding:0 24px}
header{background:var(--bar);position:sticky;top:0;z-index:5;border-bottom:1px solid #ffffff14}
header .wrap{display:flex;gap:24px;align-items:center;justify-content:space-between;
 flex-wrap:wrap;padding-top:12px;padding-bottom:12px}
.brand{display:flex;gap:12px;align-items:center;color:var(--bar-text)}
.brand strong{display:block;font-size:15px;letter-spacing:.01em}
.brand small{color:var(--bar-muted);font-size:12px}
.logo{width:34px;height:34px;border-radius:9px;color:#fff;display:grid;place-items:center;
 background:linear-gradient(135deg,#6366f1,#8b5cf6);box-shadow:0 2px 8px #6366f155}
.logo svg{width:18px;height:18px}
nav{display:flex;gap:2px;background:#ffffff0f;border-radius:10px;padding:3px}
nav a{padding:6px 16px;border-radius:8px;color:var(--bar-muted);font-weight:600;font-size:13px}
nav a:hover{color:#fff;text-decoration:none}
nav a.on{background:#ffffff1f;color:#fff}
main.wrap{padding-top:28px;padding-bottom:56px}
.page-title{margin:0 0 4px;font-size:22px;letter-spacing:-.01em}
.page-sub{margin:0 0 22px;color:var(--muted)}
h2{font-size:15px;margin:0 0 14px;font-weight:650}h3{font-size:14px;margin:0;font-weight:650}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 22px;
 margin-bottom:18px;box-shadow:var(--shadow)}
.head{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;
 margin-bottom:12px}
.head h2,.head h3{margin:0}
.muted{color:var(--muted)}
p{margin:0 0 12px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;
 margin-bottom:22px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 20px;
 box-shadow:var(--shadow);position:relative;overflow:hidden}
.stat::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--accent)}
.stat b{display:block;font-size:28px;line-height:1.15;letter-spacing:-.02em}
.stat span{color:var(--muted);font-size:13px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:0 0 12px}
.row:last-child,.row .row,td .row{margin-bottom:0}
.grow{flex:1;min-width:220px}
input,select,button,textarea{font:inherit;color:inherit;border-radius:9px;padding:8px 12px}
input,select,textarea{background:var(--field);border:1px solid var(--line);
 transition:border-color .12s,box-shadow .12s}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:.8}
input:hover,select:hover,textarea:hover{border-color:#94a3b8}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--accent);
 box-shadow:0 0 0 3px var(--accent-soft)}
button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
input.ver{width:11em}input.num{width:6.5em}input.eco{width:15em}
form.quick{display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap}
form.quick label{display:flex;flex-direction:column;gap:4px;
color:var(--muted);font-size:12px;font-weight:600}
form.quick select,form.quick input{min-width:11em;font-weight:400;color:var(--text)}
form.stack{display:flex;flex-direction:column;gap:10px;align-items:stretch}
form.stack button{align-self:flex-start}
textarea{width:100%;font:13px/1.5 ui-monospace,"Cascadia Code",Consolas,monospace;resize:vertical}
code{background:var(--accent-soft);color:var(--accent);border-radius:6px;padding:2px 6px;
 font:12px ui-monospace,Consolas,monospace;word-break:break-all}
input[type=search]{width:100%;margin-bottom:18px;padding:11px 16px;background:var(--card);
 border-radius:12px;box-shadow:var(--shadow)}
button{background:var(--accent);border:1px solid var(--accent);color:#fff;cursor:pointer;
 font-weight:600;transition:background .12s,border-color .12s}
button:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
button.ghost{background:transparent;border-color:var(--line);color:var(--text);padding:6px 12px}
button.ghost:hover{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
button.danger{color:var(--danger)}
button.danger:hover{background:#dc26261a;border-color:var(--danger);color:var(--danger)}
input[data-version]+button{visibility:hidden}
input[data-version]:focus+button,input[data-version].changed+button{visibility:visible}
details{margin:0 0 12px}
summary{cursor:pointer;color:var(--accent);font-weight:600;padding:2px 0 8px;list-style:none}
summary::-webkit-details-marker{display:none}
summary::before{content:"▸";display:inline-block;width:16px;transition:transform .12s}
details[open]>summary::before{transform:rotate(90deg)}
.scroll{overflow:auto;max-height:65vh;border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%}
th{position:sticky;top:0;background:var(--head);color:var(--muted);font-size:11px;
 font-weight:650;text-transform:uppercase;letter-spacing:.06em;z-index:1}
td,th{padding:9px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--accent-soft)}
td form{margin:0}
td.name{word-break:break-all}td.end{text-align:right}td.end form{justify-content:flex-end}
.foot{display:flex;justify-content:flex-end;margin-top:14px}
.badge,.count,.level{display:inline-block;border-radius:99px;padding:2px 10px;font-size:12px;
 font-weight:600;background:var(--accent-soft);color:var(--muted);white-space:nowrap}
.count{color:var(--accent);margin-left:6px;vertical-align:1px}
.badge.good{background:#16a34a1f;color:var(--good)}
.level{color:#fff;letter-spacing:.03em;font-size:11px}
.level.CRITICAL{background:#be123c}.level.HIGH{background:#ea580c}
.level.MEDIUM{background:#ca8a04}.level.LOW{background:#2563eb}.level.UNKNOWN{background:#64748b}
.hook{border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:12px;
 background:var(--bg)}
.hook:last-child{margin-bottom:0}
.hook.new{border-style:dashed;background:transparent}
.hook p{margin:2px 0 12px}
.option{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:12px 0;
 border-bottom:1px solid var(--line)}
.option:last-of-type{border-bottom:0}
.option small{display:block;color:var(--muted)}
.option.off{opacity:.55}
.switch{appearance:none;width:40px;height:23px;border-radius:99px;padding:0;position:relative;
 background:#cbd5e1;border:0;cursor:pointer;flex:none;transition:background .15s}
.switch::after{content:"";position:absolute;top:3px;left:3px;width:17px;height:17px;
 border-radius:50%;background:#fff;box-shadow:0 1px 2px #0003;transition:left .15s}
.switch:checked{background:var(--accent)}.switch:checked::after{left:20px}
.switch:disabled{opacity:.6;cursor:default}
.notice{border-radius:10px;padding:11px 16px;margin-bottom:18px;border:1px solid;font-weight:500}
.notice.ok{border-color:#16a34a66;background:#16a34a14}
.notice.bad{border-color:#dc262666;background:#dc262614}
.stats{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px}
.stat{display:flex;align-items:baseline;gap:8px;padding:8px 16px;border-radius:99px}
.stat::before{display:none}
.stat b{font-size:18px}
td .ver{width:9em;padding:4px 8px;border-color:transparent;background:transparent}
td .ver:hover,td .ver:focus{border-color:var(--line);background:var(--field)}
td,th{padding:5px 14px}
td .ghost{padding:3px 10px;font-size:12px}
td .badge{font-size:11px;padding:1px 8px}
.scroll{max-height:60vh}
@media(max-width:640px){.wrap{padding:0 14px}nav{width:100%}nav a{flex:1;text-align:center}
 input.ver,input.eco{width:100%}.card{padding:16px}}
"""

# Filtering, confirmations, saving the channel on change, showing "Lưu" when edited.
SCRIPT = """
const box=document.getElementById('filter');
if(box)box.addEventListener('input',()=>{const q=box.value.toLowerCase();
for(const r of document.querySelectorAll('tr[data-name]'))
r.hidden=!r.dataset.name.includes(q);});
for(const b of document.querySelectorAll('[data-confirm]'))
b.addEventListener('click',e=>{if(!confirm(b.dataset.confirm))e.preventDefault();});
for(const s of document.querySelectorAll('[data-autosubmit]'))
s.addEventListener('change',()=>s.form.submit());
for(const i of document.querySelectorAll('[data-version]'))
i.addEventListener('input',()=>i.classList.toggle('changed',i.value!==i.defaultValue));
"""
