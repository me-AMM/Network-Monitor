"""The look shared by the monitoring website (web.py) and the mailbox page (mail_web.py): colors for light and
dark mode, tables, cards, buttons and the bar chart. Only CSS, so it is safe to put into both pages."""

CSS = """:root{--bg:#F2F4F8;--card:#fff;--bd:#E1E5ED;--tx:#0F172A;--mu:#64748B;--ac:#2457D6;--ok:#15803D;--okb:#DCFCE7;--bad:#B91C1C;--badb:#FEE2E2;--wait:#475569;--waitb:#EAEEF4;--warn:#B45309}
@media(prefers-color-scheme:dark){:root{--bg:#0F1319;--card:#171C24;--bd:#28303C;--tx:#E7EBF2;--mu:#8C97A9;--ac:#3B82F6;--ok:#4ADE80;--okb:#13301F;--bad:#F87171;--badb:#3A1719;--wait:#9AA6B8;--waitb:#232B37;--warn:#FBBF24}}
*{box-sizing:border-box}body{margin:0;font:15px Segoe UI,system-ui,sans-serif;background:var(--bg);color:var(--tx)}
.wrap{max-width:1100px;margin:0 auto;padding:24px 20px}h1{margin:0;font-size:24px}h2{font-size:17px;margin:26px 0 10px}p.mu,.mu{color:var(--mu)}
nav{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:14px 0 18px}nav a,button,.btn{background:var(--card);color:var(--tx);border:1px solid var(--bd);border-radius:8px;padding:8px 14px;text-decoration:none;font:inherit;cursor:pointer}
nav a.on,button.pri{background:var(--ac);border-color:var(--ac);color:#fff;font-weight:600}nav form{margin-left:auto}
.chips{display:flex;gap:10px;flex-wrap:wrap;margin:6px 0 16px}.chip{background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:7px 14px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);border-radius:12px;overflow:hidden}
th{text-align:left;color:var(--mu);font-size:12px;padding:10px 12px;background:var(--bg)}td{padding:10px 12px;border-top:1px solid var(--bd);vertical-align:top}
.pill{display:inline-block;border-radius:12px;padding:3px 11px;font-size:12px;font-weight:700}.reachable{background:var(--okb);color:var(--ok)}.no_response{background:var(--badb);color:var(--bad)}.not_checked{background:var(--waitb);color:var(--wait)}
.High{color:var(--bad);font-weight:700}.Medium{color:var(--warn);font-weight:700}.Low{color:var(--ok);font-weight:700}.Unverified{color:var(--mu);font-weight:700}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:14px 0}.panel{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:16px 18px;margin:14px 0}.grid .panel{margin:0}
.panel h3{margin:0 0 10px;font-size:15px}.kv{display:flex;justify-content:space-between;gap:12px;padding:3px 0}.kv a{color:var(--ac)}
.plot{height:190px;display:flex;align-items:flex-end;gap:4px;border-bottom:1px solid var(--bd)}.col{flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;align-items:center}
.col .bar{width:62%;max-width:64px;min-height:2px;background:var(--ac);border-radius:6px 6px 0 0}.col .num{font-weight:700;font-size:13px;margin-bottom:3px}.axis{display:flex;gap:4px;margin-top:6px}.axis span{flex:1;text-align:center;font-size:12px;color:var(--mu)}
.seg{display:inline-flex;gap:6px;margin-left:10px}.seg a{padding:3px 11px;border:1px solid var(--bd);border-radius:12px;font-size:13px;text-decoration:none;color:var(--tx)}.seg a.on{background:var(--ac);border-color:var(--ac);color:#fff}a.dev{color:var(--ac)}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:16px 18px;max-width:440px}.card.wide{max-width:none;margin-bottom:12px}
input,textarea{width:100%;font:inherit;color:var(--tx);background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:9px 11px;margin:6px 0 12px}textarea{min-height:260px;font-family:Consolas,monospace}
label{font-size:13px;color:var(--mu)}.err{color:var(--bad)}.okmsg{color:var(--ok)}.tbl{overflow-x:auto}
.brand{display:flex;align-items:center;gap:12px}.brand img{width:38px;height:38px;border-radius:9px}
"""
