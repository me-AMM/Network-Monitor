/* Settings: a honeycomb of 13 tiles, one setting each. The left side shows the tile that is open.
   The server always wants all settings at once, so a form here only holds what somebody can change, and allSettings() adds the rest. */
"use strict";

let CFG = null, OPEN = "", FOUND = null;        // everything from /api/settings, the open tile, the result of the search for devices
let WANT = {};                                  // switches that were turned but not saved yet, because something is still missing
let KIND = "", CODES = null, SURE = false;      // the kind that was picked, new recovery codes, "really remove?"
const cfg = key => key in WANT ? WANT[key] : CFG.settings[key];
const saved = key => CFG.settings.saved[key];

/* ---- parts of a form */
const sw = (key, text, on) => `<button class="sw" role="switch" aria-checked="${!!on}" data-focus="sw-${key}" data-switch="${key}"><i></i>${text}</button>`;
const input = (name, label, value = "", type = "text", more = "") => `<label class="f">${label}<input name="${name}" type="${type}" value="${esc(value)}" autocomplete="off" ${more}></label>`;
const secret = (name, label) => input(name, label, "", "password", `autocomplete="new-password" placeholder="${saved(name) ? "Saved. Leave empty to keep it." : ""}"`);
const tick = (name, text, on) => `<label class="t"><input type="checkbox" name="${name}" data-tick ${on ? "checked" : ""}>${text}</label>`;
const choice = (name, label, options, value) => `<label class="f">${label}<select name="${name}">${options.map(([v, text]) => `<option value="${esc(v)}" ${v === value ? "selected" : ""}>${esc(text)}</option>`).join("")}</select></label>`;
const act = (...inside) => `<div class="act"><div class="two">${inside.join("")}</div></div>`;
const doing = (what, text, main) => `<button class="${main ? "main" : "second"}" data-do="${what}">${text}</button>`;
const file = (what, label, text) => `<div class="act"><label class="f">${label}<input type="file" accept=".csv" data-file></label><div class="two">${doing(what, text)}</div></div>`;
const copies = (what, list, label) => list.length ? `<div class="act"><label class="f">${label}<select data-copy>${list.map(([v, text]) => `<option value="${esc(v)}">${esc(text)}</option>`).join("")}</select></label><div class="two">${doing(what, "Put this copy back")}</div></div>` : "";

const gmail = () => cfg("smtp_host") === "smtp.gmail.com" || !cfg("smtp_host");
const onOff = on => on ? "On" : "Off";
const TILES = {
  mail: { name: "Email", title: "Tell me by email", state: () => onOff(CFG.settings.email_enabled), off: () => !CFG.settings.email_enabled, html: () => sw("email_enabled", "Send me an email when something happens", cfg("email_enabled")) +
    (!cfg("email_enabled") ? `<p class="q">One email for every new incident, sent through your own email account. ${CFG.settings.telegram_enabled ? "Telegram already reaches you, so you do not need this." : ""}</p>` : `<div class="unfold">
      <label class="f">Your email is from<select data-provider><option value="gmail" ${gmail() ? "selected" : ""}>Gmail</option><option value="other" ${gmail() ? "" : "selected"}>Another provider</option></select></label>
      ${gmail() ? "" : input("smtp_host", "Mail server", cfg("smtp_host"), "text", 'placeholder="smtp.example.com"') + input("smtp_port", "Port", cfg("smtp_port"), "number") + choice("smtp_security", "Protection", [["starttls", "STARTTLS (port 587)"], ["ssl", "SSL (port 465)"], ["none", "None"]], cfg("smtp_security"))}
      ${input("smtp_user", gmail() ? "Your Gmail address" : "User name", cfg("smtp_user"))}${secret("smtp_password", gmail() ? "App password" : "Password")}
      ${gmail() ? '<p class="q">Gmail needs an app password, not your normal one. You make it in your Google account under Security.</p>' : '<p class="q">Outlook.com does not accept this kind of sign-in any more. Use Telegram instead.</p>' + input("mail_from", "Sender address (only if your user name is not an email address)", cfg("mail_from"))}
      ${input("mail_to", "Send the alerts to (several with commas)", cfg("mail_to"))}${tick("email_resolved", "Also tell me when it is over", cfg("email_resolved"))}
      ${act(doing("save", "Save", true), doing("test", "Send a test"))}</div>`) },
  tele: { name: "Telegram", title: "Tell me on Telegram", state: () => onOff(CFG.settings.telegram_enabled), off: () => !CFG.settings.telegram_enabled, html: () => {
    const ready = saved("telegram_token") && CFG.settings.telegram_chat, bot = `<ol><li>In Telegram, search for <b>@BotFather</b>, open it and write <b>/newbot</b>. Answer its questions.</li><li>Copy the token it gives you and paste it here.</li><li>Open your new bot and write anything to it. Then press the button.</li></ol>${secret("telegram_token", "Bot token")}${act(doing("chat", "Save and find my chat", !ready))}`;
    return sw("telegram_enabled", "Send me a message on my phone", cfg("telegram_enabled")) + (!cfg("telegram_enabled") ? '<p class="q">Turn it on, and I show you the three steps.</p>' : `<div class="unfold">${ready ? "" : bot}
      ${ready || saved("telegram_token") ? input("telegram_chat", "Chat ID", cfg("telegram_chat")) + tick("telegram_resolved", "Also tell me when it is over", cfg("telegram_resolved")) + act(doing("save", "Save", true), doing("telegram", "Send a test")) : ""}
      ${ready ? more("bot", "Connect another bot or chat", bot) : ""}<p class="q">The messages go through Telegram. They hold device names, but no addresses.</p></div>`);
  } },
  beat: { name: "Heartbeat", title: "Notice when this PC dies", state: () => onOff(CFG.settings.heartbeat_enabled), off: () => !CFG.settings.heartbeat_enabled, html: () => sw("heartbeat_enabled", "Call out every 5 minutes", cfg("heartbeat_enabled")) +
    `<p>If this PC dies, it cannot warn you. So it calls a service on the internet, and that service warns you when the calls stop.</p>` + (!cfg("heartbeat_enabled") ? "" : `<div class="unfold"><p class="q">Make a check at such a service with a period of 5 minutes and a grace time of 10 minutes, and paste its https:// address here. The call says nothing about your network.</p>
      ${secret("heartbeat_url", "Address of your check")}${act(doing("save", "Save", true), doing("heartbeat", "Call it now"))}</div>`) },
  pop: { name: "Pop-ups", title: "Messages on the monitoring PC", state: () => onOff(CFG.settings.tray_popups), off: () => !CFG.settings.tray_popups, html: () => sw("tray_popups", "Show a message next to the clock", cfg("tray_popups")) +
    `<p class="q">You see them while the Network Monitor window is open in the background. When it runs as a Windows service there is no window, so use Telegram or email.</p>` },
  find: { name: "Find new", title: "Find new devices", state: () => "Search", html: findHtml },
  list: { name: "My devices", title: "Change a device", state: () => `${DEVICES.length} of ${MAX}`, html: listHtml },
  scan: { name: "Scanning", title: "How I check your devices", state: () => NET.status.paused ? "Paused" : NET.status.consent ? "On" : "Only pings", off: () => NET.status.paused || !NET.status.consent, html: () => sw("run", `Watch my devices, every ${NET.status.every} seconds`, !NET.status.paused) +
    (NET.status.consent ? `<p>I also scan every device for risks: a quick scan every 30 minutes and a UDP scan once a day. The switch above pauses these too.</p><p class="q">Only scan devices that you own or have written permission to test.</p>${NET.status.nmap ? act(doing("deep", "Look deeper at all devices")) + '<p class="q">The deep scan looks at more ports. It takes a few minutes per device.</p>' : '<p class="bad">The program nmap was not found on the monitoring PC, so nothing can be scanned. Get it from nmap.org.</p>'}` : `<div class="notice act">${consentForm(NET.status)}</div>`) },
  rules: { name: "Known risks", title: "What I warn you about", state: () => plural(CFG.rules.count, "rule"), html: () => `<p>I know ${plural(CFG.rules.count, "rule")} about risky services. Each one says what the service is, why it matters and how to fix it.</p><p>You can add your own. An update keeps them.</p>
      ${file("rules-upload", "A CSV file with your rules", "Add my rules")}${more("columns", "How the file must look", `<p>The first row must be:</p><p class="key">${esc(CFG.rules.columns.join(","))}</p>`)}
      ${CFG.rules.backups.length ? more("copies", "Go back to a saved copy", `<p class="q">A copy is saved before every change.</p>${copies("rules-restore", CFG.rules.backups.map(b => [b.name, `${b.when}, ${plural(+b.rules, "rule")}`]), "Copy")}`) : ""}` },
  pass: { name: "Passwords", title: "Change a password", state: () => "2 users", html: () => `${choice("who", "For", [["viewer", "Viewer, sees only what is up or down"], ["admin", "Admin, may change everything"]])}${input("pw", "New password", "", "password", 'autocomplete="new-password"')}${act(doing("password", "Save password", true))}
      <p class="q">Forgot the admin password, or lost your phone? On the monitoring PC, open the Network Monitor window and use "Reset the admin sign-in". When it runs as a Windows service, stop the service first.</p>` },
  codes: { name: "Recovery", title: "If you lose your phone", state: () => `${plural(CFG.codes, "code")} left`, html: () => CODES ? `<p>Each code works once. <b>They are shown only now.</b> Print them, or put them in your password manager. The old ones stopped working.</p><pre class="key">${CODES.map(esc).join("\n")}</pre><button class="main" data-do="codes-done">I saved them</button>` :
      `<p>Each recovery code lets you in once without your phone. You have <b>${CFG.codes} left</b>. Keep them away from this PC.</p>${input("code", "A new code from your authenticator app", "", "text", 'autocomplete="one-time-code" maxlength="20" inputmode="numeric"')}${act(doing("recovery", "Make new recovery codes", true))}<p class="q">New codes replace the old ones.</p>` },
  page: { name: "This page", title: "Who can open this page", state: () => CFG.settings.web_https ? "Protected" : "Not protected", html: () => choice("web_bind", "People on", [["all", "My networks"], ["local", "Only the monitoring PC"]], cfg("web_bind")) + sw("web_https", "Protect the connection (HTTPS)", cfg("web_https")) +
      (cfg("web_https") ? "" : '<p class="bad">Without it, admins can only sign in on the monitoring PC.</p>') + input("web_port", "Port", cfg("web_port"), "number") + act(doing("save", "Save", true)) + '<p class="q">After a change here the page starts again, and you may have to sign in again.</p>' +
      more("certificate", "The certificate", `<p>Your browser warns once, because I make my own certificate. On the monitoring PC, compare the fingerprint it shows with this one:</p><p class="key">${esc(CFG.fingerprint) || "None yet"}</p>${act(doing("certificate", "Make a new certificate"))}`) },
  log: { name: "The log", title: "Did anybody change the log?", state: () => !CFG.log.running ? "Not running" : CFG.log.ok === null ? "Not checked" : CFG.log.ok ? "In order" : "Look here", alarm: () => CFG.log.ok === false || !CFG.log.running, html: () => {
    const l = CFG.log;
    return `<p>I write down every incident and every admin action, chained with a secret key. If somebody changes a line, I notice.</p>` + (!l.running ? '<p class="bad">The log is not running.</p>' : l.ok === null ? "<p>I have not checked it yet.</p>" : l.ok ? `<p class="good">It is in order. Checked ${since(l.checked_at)}.</p>` :
      `<div class="notice alarm act"><b class="t">${plural(l.problems.length, "difference")}, checked ${since(l.checked_at)}</b><ul>${l.problems.map(p => `<li>${esc(p)}</li>`).join("")}</ul><label class="t"><input type="checkbox" data-agree>I looked at every difference. Treat the incident list as correct from now on.</label>${doing("log-accept", "Accept")}</div>`) +
      act(doing("log-check", "Check it now", true)) + more("anchor", "Check the code from an alert email", `<p>Every alert email ends with a code. If it is still in the log, nothing before that email was changed.</p><div class="act">${input("anchor", "The code", "", "text", 'maxlength="60" placeholder="#1042 9f3a1c0b"')}<div class="two">${doing("log-anchor", "Check the code")}</div></div>${l.anchor ? `<p class="q">The newest code is ${esc(l.anchor)}.</p>` : ""}`);
  } },
  look: { name: "Light or dark", title: "Light or dark", state: () => ({ light: "Light", dark: "Dark" })[document.documentElement.dataset.theme] || "Like Windows", html: () => `<div class="chips" role="group" aria-label="Colors">${[["", "Like Windows"], ["light", "Light"], ["dark", "Dark"]].map(([v, text]) => `<button data-look="${v}" aria-pressed="${(document.documentElement.dataset.theme || "") === v}">${text}</button>`).join("")}</div><p class="q">This only changes your own screen.</p>` }
};

/* ---- finding and changing devices */
function findHtml() {
  const f = FOUND || {};
  if (!NET.status.consent) return `<div class="notice act">${consentForm(NET.status)}</div>`;
  return `<p>I look around on the monitoring PC's own network. It can take a minute.</p>${act(`<button class="main ${f.state === "running" ? "working" : ""}" data-do="find" ${f.state === "running" ? "disabled" : ""}>${f.state === "running" ? "Searching" : f.found ? "Search again" : "Search now"}</button>`)}
    ${f.problem ? `<p class="bad">${esc(f.problem)}</p>` : ""}${!f.found ? "" : !f.found.length ? `<p><b>Nothing new</b> on ${esc(f.network)}. Every device that answered is already in your list.</p>` : `<div class="act unfold"><p><b>I found ${f.found.length} new on ${esc(f.network)}.</b> Tick only what you own or may test. ${f.free ? `There is room for ${f.free}.` : `Your list is full (${MAX}), so remove some first.`}</p>
      ${f.found.map((d, i) => `<div class="t"><input type="checkbox" data-found="${i}" aria-label="Add ${esc(d.ip)}"><div style="flex:1;min-width:0"><input name="name${i}" value="${esc(d.name)}" maxlength="20" aria-label="Name for ${esc(d.ip)}" class="plain"><span class="q">${esc(d.ip)}, ${esc((d.type || "Unknown device").replace("Likely ", "looks like: "))}${d.vendor ? `, ${esc(d.vendor)}` : ""}</span></div></div>`).join("")}
      <div class="two">${doing("find-add", "Add the ticked ones", true)}</div></div>`}`;
}

const picked = () => AT.rest[1] === undefined ? "" : AT.rest[1];
function listHtml() {
  const d = BY.get(picked()), names = DEVICES.map(x => x.name).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  if (picked() && !d) return `<p>This device is not in your list any more.</p><a class="main" href="#/settings/list">Back to the list</a>`;
  return `<label class="f">Which one?<select data-which><option value="">Add a new device</option>${names.map(n => `<option ${d?.name === n ? "selected" : ""}>${esc(n)}</option>`).join("")}</select></label>
    <div class="act">${input("new_name", "Name", d?.name, "text", 'maxlength="20"')}${input("address", "Address", d?.ip, "text", 'placeholder="192.168.1.20" inputmode="decimal"')}
    <p class="f" style="margin-bottom:6px">What is it?</p><div class="kinds">${[["", "scan", "Let the scan decide"], ...Object.entries(GROUPS).filter(([k]) => k !== "all").map(([k, g]) => [k, g[1], g[2]])].map(([k, art, text]) => `<button data-kind-pick="${k}" aria-pressed="${KIND === k}">${small(art)}${text}</button>`).join("")}</div>
    <div class="two">${doing("device", d ? "Save" : "Add", true)}${d ? doing("device-remove", SURE ? "Yes, remove it" : "Remove") : ""}</div>${d ? `<p class="q">${SURE ? "Its open problems are closed. What happened stays in the history." : "With a new name or address, the scans start from the beginning."}</p>` : ""}</div>
    ${more("all", "The whole list at once", `<p class="q">Before you upload, put back or remove a list, I save a copy of it.</p>
      <div class="act"><label class="f">One device per line: name,address<textarea data-lines>${esc(DEVICES.map(x => `${x.name},${x.ip}`).join("\n"))}</textarea></label><div class="two">${doing("devices-save", "Save this list")}</div></div>
      ${file("devices-upload", "A CSV file. Its first line must be: device_name,ip_address", "Upload and replace")}${copies("devices-restore", CFG.lists.map(n => [n, n]), "A saved copy")}
      <div class="act"><label class="t"><input type="checkbox" data-agree>Remove all devices. Nothing is watched then.</label><div class="two">${doing("devices-empty", "Empty the list")}</div></div>`)}`;
}

/* ---- the map of tiles */
const CORNERS = { reach: ["How I reach you", 380, 300, ["mail", "tele", "beat", "pop"]], watch: ["What I watch", 1330, 300, ["find", "list", "scan", "rules"]], door: ["Who gets in", 380, 985, ["pass", "codes", "page"]], rest: ["This program", 1330, 985, ["log", "look"]] };
const TILE_AT = {}, SETTINGS_EYE = [855, 650];
for (const [, x, y, keys] of Object.values(CORNERS)) {
  const rows = keys.length === 2 ? [keys] : [keys.slice(0, 2), keys.slice(2)];
  rows.forEach((row, r) => row.forEach((key, i) => { TILE_AT[key] = [x + (i - (row.length - 1) / 2) * 232 + (rows.length === 1 ? 0 : r && row.length === 2 ? 58 : -58), y + (r - (rows.length - 1) / 2) * 205]; }));
}
function drawSettings(jump) {
  const world = $("#sworld");
  world.innerHTML = `<rect x="-4000" y="-4000" width="10000" height="10000" fill="url(#hx)" pointer-events="none"/>` + Object.values(CORNERS).map(([, x, y]) => cable(SETTINGS_EYE, [x, y], 30)).join("") + eyeAt(SETTINGS_EYE, 1.75, "settings") +
    Object.values(CORNERS).map(([name, x, , keys]) => `<text class="gt" x="${x}" y="${Math.min(...keys.map(k => TILE_AT[k][1])) - 162}">${name}</text>` + keys.map(k => {
      const t = TILES[k], alarm = t.alarm?.();
      return `<g class="set ${t.off?.() ? "off" : ""} ${OPEN === k ? "sel" : ""}" data-to="${to("settings", k)}" ${button} aria-label="${t.name}, ${esc(t.state())}" transform="translate(${TILE_AT[k]})"><g class="up">${tile(130, 22, alarm)}<g class="ic"><use href="#i-${k}" x="-46" y="-92" width="92" height="84"/></g><text class="nm" y="34">${t.name}</text><text class="st" y="64">${esc(t.state())}</text>${alarm ? mark(82, -78, 2) : ""}</g></g>`;
    }).join("")).join("");
  world.classList.toggle("nearset", !!OPEN);
  aimSettings(jump);
}
function aimSettings(jump) {
  const map = $("#smap"), W = map.clientWidth, H = map.clientHeight, world = $("#sworld");
  if (!W) return;
  const [x, y] = OPEN ? TILE_AT[OPEN] : [850, 632], s = OPEN ? Math.min(W / 620, H / 560, 1.35) : Math.min(W / 1640, H / 1370);
  world.classList.toggle("still", !!jump);
  $("#ssvg").setAttribute("viewBox", `0 0 ${W} ${H}`);
  world.style.transform = `translate(${W / 2 - x * s}px,${H / 2 - y * s}px) scale(${s})`;
  lookAt("settings", SETTINGS_EYE, OPEN ? TILE_AT[OPEN] : null);
  if (jump) requestAnimationFrame(() => requestAnimationFrame(() => world.classList.remove("still")));
}

const tileRow = (k, last) => link(to("settings", k), k, TILES[k].off?.(), TILES[k].name, `<span class="${TILES[k].alarm?.() ? "bad" : ""}">${esc(TILES[k].state())}</span>`, last);
function settingsText() {
  if (OPEN) return `<h1 class="s">${TILES[OPEN].title}</h1>${TILES[OPEN].html()}`;
  const s = CFG.settings, ways = [s.telegram_enabled && "on Telegram", s.email_enabled && "by email"].filter(Boolean);
  const top = `<h1>${ways.length ? `I reach you ${ways.join(" and ")}` : "I cannot reach you yet"}</h1><p>${ways.length ? "When something happens, you hear it right away." : "Turn on Telegram or email. Until then you only see problems when you look here."}</p>`;
  if (onPhone()) return top + Object.values(CORNERS).map(([name, , , keys]) => `<h2>${name}</h2>${keys.map((k, i) => tileRow(k, i === keys.length - 1)).join("")}`).join("");
  return top + ["tele", "mail", "beat"].map((k, i) => tileRow(k, i === 2)).join("") + `<p class="q">Pick any tile in the picture to change it.</p>`;
}
function showSettings(dir, jump) {
  if (AT.page !== "settings" || !CFG || !NET) return;
  side(settingsText(), OPEN ? crumbs(["#/settings", "Settings"], TILES[OPEN].name) : crumbs("Settings"), dir);
  drawSettings(jump);
}
async function loadSettings() { CFG = await get("/api/settings"); }
/* after a change: new data, and the form is drawn again also when somebody still has the cursor in it */
async function again() {
  WANT = {};
  await Promise.all([loadSettings(), refresh(false)]);
  side.last = "";
  showSettings("");
}

PAGES.settings = {
  async show(rest, dir) {
    const from = OPEN, wasHere = PAGES.settings.here === AT.page && $("#sworld").innerHTML;
    OPEN = rest[0] in TILES ? rest[0] : "";
    PAGES.settings.here = AT.page;
    WANT = {}; SURE = false;
    if (from !== "codes" || OPEN !== "codes") CODES = null;
    KIND = BY.get(picked())?.chosen || "";
    if (CFG) showSettings(dir, !wasHere); else side(`<h1 class="s">Looking it up</h1>`, crumbs("Settings"), dir);
    try { await loadSettings(); } catch (e) { if (!CFG && AT.page === "settings") side(`<h1 class="s">I cannot show the settings now</h1><p class="bad">${esc(e.message)}</p>`, crumbs("Settings"), dir); return; }
    showSettings(side.last.includes("Looking it up") ? dir : "", !wasHere);
    if (OPEN === "find") watchSearch();
  },
  up: () => OPEN ? (picked() ? to("settings", OPEN) : to("settings")) : to()
};
new ResizeObserver(() => aimSettings(true)).observe($("#smap"));

/* ---- sending */
const SWITCH_KEYS = ["tray_popups", "email_enabled", "email_resolved", "telegram_enabled", "telegram_resolved", "heartbeat_enabled", "web_https"];
function allSettings(what, changed = {}) {
  const all = { ...CFG.settings, ...WANT, ...changed }, form = { what };
  for (const field of $$("#say [name]")) all[field.name] = field.matches("[type=checkbox]") ? field.checked : field.value;
  Object.assign(all, changed);
  for (const [key, value] of Object.entries(all)) {
    if (key === "saved") continue;
    if (SWITCH_KEYS.includes(key)) { if (value) form[key] = "on"; } else form[key] = value;
  }
  return form;
}
const value = name => $(`#say [name="${name}"]`)?.value ?? "";
const fileForm = b => { const form = new FormData(), chosen = b.closest(".act").querySelector("[data-file]").files[0]; if (chosen) form.append("file", chosen); return form; };
const copyOf = b => ({ name: b.closest(".act").querySelector("[data-copy]").value });
const agree = b => b.closest(".act").querySelector("[data-agree]").checked ? { agree: "yes" } : {};
const ACTIONS = {
  save: b => press(b, "/admin/settings", allSettings("save"), again),
  test: b => press(b, "/admin/settings", allSettings("test")),
  telegram: b => press(b, "/admin/settings", allSettings("telegram")),
  heartbeat: b => press(b, "/admin/settings", allSettings("heartbeat")),
  chat: b => press(b, "/admin/settings", allSettings("chat", { telegram_enabled: true }), done => {
    if (done.chats.length === 1) return again();
    for (const old of $$("#say [name=telegram_chat],#say .picked-chat")) (old.closest("label") || old).remove();       // several people wrote: ask who it is
    b.closest(".two").insertAdjacentHTML("beforebegin", choice("telegram_chat", "Which one is you?", done.chats.map(([id, name]) => [id, `${name}, ${id}`])) + `<p class="picked-chat">${doing("save", "Save this chat", true)}</p>`);
  }),
  deep: b => press(b, "/admin/deep-scan"),
  "rules-upload": b => press(b, "/admin/rules/upload", fileForm(b), again),
  "rules-restore": b => press(b, "/admin/rules/restore", copyOf(b), again),
  password: b => press(b, "/admin/password", { who: value("who"), pw: value("pw") }, () => { $("#say [name=pw]").value = ""; }),
  recovery: b => press(b, "/admin/recovery", { code: value("code") }, done => { CODES = done.codes; return again(); }),
  "codes-done": () => { CODES = null; again(); },
  certificate: b => press(b, "/admin/certificate", {}, again),
  "log-check": b => press(b, "/admin/log/check", {}, again),
  "log-accept": b => press(b, "/admin/log/accept", { ...agree(b), seen: CFG.log.problems.length }, again),
  "log-anchor": b => press(b, "/admin/log/anchor", { anchor: value("anchor") }),
  find: b => press(b, "/admin/find", {}, () => watchSearch()),
  "find-add": b => {
    const form = new FormData();
    for (const box of $$("[data-found]:checked")) { const i = box.dataset.found; form.append("tick", i); form.append(`name${i}`, value(`name${i}`)); form.append(`ip${i}`, FOUND.found[i].ip); }
    return press(b, "/admin/find/add", form, async () => { FOUND = null; await again(); location.hash = to(); });
  },
  device: b => {
    const old = picked(), name = value("new_name").trim();
    return press(b, "/admin/device", { name: old, new_name: name, address: value("address").trim(), kind: KIND }, async () => { await again(); if (name !== old) location.hash = to("settings", "list", name); });
  },
  "device-remove": b => {
    if (!SURE) { SURE = true; side.last = ""; return showSettings(""); }
    return press(b, "/admin/device/remove", { name: picked(), agree: "yes" }, async () => { SURE = false; await again(); location.hash = to("settings", "list"); });
  },
  "devices-save": b => press(b, "/admin/devices", { devices: $("[data-lines]").value }, again),
  "devices-upload": b => press(b, "/admin/devices/upload", fileForm(b), again),
  "devices-restore": b => press(b, "/admin/devices/restore", copyOf(b), again),
  "devices-empty": b => press(b, "/admin/devices/empty", agree(b), again)
};
/* A switch is saved at once when nothing is missing. Otherwise the fields unfold first, and "Save" turns it on. */
const COMPLETE = { tray_popups: () => true, email_enabled: () => cfg("smtp_host") && cfg("mail_to"), telegram_enabled: () => saved("telegram_token") && cfg("telegram_chat"), heartbeat_enabled: () => saved("heartbeat_url"), web_https: () => false };

async function watchSearch() {
  clearTimeout(watchSearch.timer);
  try { FOUND = await get("/api/found", {}, true); } catch { return; }
  if (AT.page !== "settings" || OPEN !== "find") return;
  showSettings("");
  if (FOUND.state === "running") watchSearch.timer = setTimeout(watchSearch, 2000);
}

document.addEventListener("click", e => {
  const at = q => e.target.closest(q);
  let b;
  if (AT.page !== "settings" || !CFG) return;
  if (b = at("[data-do]")) ACTIONS[b.dataset.do](b);
  else if (b = at("[data-switch]")) {
    const key = b.dataset.switch, on = b.getAttribute("aria-checked") !== "true";
    if (key === "run") return void press(b, "/admin/pause", { paused: on ? "no" : "yes" }, again);
    if (key !== "web_https" && (!on && CFG.settings[key] || on && COMPLETE[key]())) return void press(b, "/admin/settings", allSettings("save", { [key]: on }), again);
    for (const field of $$("#say [name]:not([type=password])")) WANT[field.name] = field.matches("[type=checkbox]") ? field.checked : field.value;       // keep what was typed
    WANT[key] = on;
    side.last = "";
    showSettings("");
    $(`[data-switch="${key}"]`)?.focus({ preventScroll: true });
  } else if (b = at("[data-kind-pick]")) {
    KIND = b.dataset.kindPick;
    for (const x of $$("[data-kind-pick]")) x.setAttribute("aria-pressed", x === b);
  } else if (b = at("[data-look]")) {
    try { b.dataset.look ? localStorage.setItem("look", b.dataset.look) : localStorage.removeItem("look"); } catch { /* it then only holds until the page is closed */ }
    look(b.dataset.look);
    showSettings("");
  } else if (at("#smap") && !at("[data-to]") && OPEN) location.hash = PAGES.settings.up();
});
document.addEventListener("change", e => {
  if (e.target.matches("[data-which]")) location.hash = e.target.value ? to("settings", "list", e.target.value) : to("settings", "list");
  if (e.target.matches("[data-provider]")) {
    for (const field of $$("#say [name]:not([type=password])")) WANT[field.name] = field.matches("[type=checkbox]") ? field.checked : field.value;
    Object.assign(WANT, e.target.value === "gmail" ? { smtp_host: "smtp.gmail.com", smtp_port: 587, smtp_security: "starttls", mail_from: "" } : { smtp_host: gmail() ? "smtp." : cfg("smtp_host") });
    side.last = "";
    showSettings("");
  }
});
