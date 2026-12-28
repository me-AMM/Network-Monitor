/* My network: the honeycomb map on the right and what needs somebody on the left. On a phone the picture is above the text.
   Admins see groups by kind. A viewer sees one group and only whether a device answers. */
"use strict";

const GROUPS = {                        // kind -> [name of the group, drawing, one of them]. The order is the way round the eye.
  camera: ["Cameras", "camera", "Camera"], network: ["Internet and Wi-Fi", "router", "Wi-Fi or router"], phone: ["Phones and TVs", "phone", "Phone or TV"],
  other: ["Other devices", "other", "Something else"], computer: ["Computers", "pc", "Computer"], server: ["Servers", "server", "Server or storage"],
  printer: ["Printers", "printer", "Printer"], all: ["Your devices", "pc", "Device"]
};
const EYE_AT = [0, 0], TILE_W = 112, TILE_H = 99, TILE_R = 63;
let DEVICES = [], BY = new Map(), THINGS = [], PLACES = {}, SPOT = new Map(), BOX = [0, 0, 1, 1], drawn = "";

/* ---- one device: how is it doing? "bad" = a risk or a change, "off" = an incident because it does not answer,
        "wait" = nothing is known yet, "ok" = it answers */
function stateOf(d) {
  const problems = d.problems || [];
  if (problems.some(p => p.sort === "quiet")) return "off";
  if (problems.length) return "bad";
  if (d.status === "no_response") return ADMIN ? "wait" : "off";
  return d.status === "reachable" ? "ok" : "wait";
}
const scanned = d => Object.values(d.scans || {}).some(([, worked]) => worked);
const scanFailed = d => Object.keys(d.scans || {}).length > 0 && !scanned(d);
const sleeping = d => d.status === "no_response";
const isBad = d => d.state === "bad" || d.state === "off";
const artOf = d => d.kind === "network" && /access point/i.test(d.type) ? "wifi" : d.kind === "phone" && /media/i.test(d.type) ? "tv" : GROUPS[d.kind][1];
const clusterOf = name => (NET.together || []).find(g => g.names.includes(name));
/* does it stand out on the map? In an outage of many devices only one of them does. */
const stands = d => isBad(d) && (d.state === "bad" || !clusterOf(d.name) || headOf(clusterOf(d.name)) === d.name || d.problems.some(p => p.sort !== "quiet"));
const headOf = cluster => cluster.lead || cluster.names[0];

function word(d) {
  if (isBad(d)) return `<span class="bad">${ADMIN ? esc(d.problems.length > 1 ? `${d.problems.length} problems` : d.problems[0].short) : "Not answering"}</span>`;
  if (d.busy) return `<span class="wait">Being scanned now</span>`;
  if (d.status === "not_checked") return `<span class="wait">${NET.status?.paused ? "Not checked, paused" : "First check soon"}</span>`;
  if (sleeping(d)) return `<span class="wait">No answer to the last check</span>`;
  if (ADMIN && !scanned(d)) return `<span class="wait">Answers, ${scanFailed(d) ? "but the scan failed" : "not scanned yet"}</span>`;
  return "<span>All fine</span>";
}

/* What needs somebody, the most urgent first: outages of many devices, then risks and changes, then single outages. */
function things() {
  const out = (NET.together || []).map(g => ({ head: headOf(g), cluster: g, rank: 0 }));
  for (const d of DEVICES) if (isBad(d)) {
    const rest = ADMIN ? d.problems.filter(p => p.sort !== "quiet" || !clusterOf(d.name)) : [1];
    if (rest.length) out.push({ head: d.name, rank: ADMIN && rest.some(p => p.sort !== "quiet" && p.severity === "High") ? 1 : ADMIN && rest.some(p => p.sort !== "quiet") ? 2 : 3 });
  }
  return out.sort((a, b) => a.rank - b.rank);
}

/* ---- the lists on the left */
const link = (address, art, asleep, title, text, last) => `<a class="go ${last ? "last" : ""}" href="${esc(address)}">${small(art, asleep)}<span><b>${esc(title)}</b>${text}</span></a>`;
const deviceRow = (d, last) => link(to("device", d.name), artOf(d), sleeping(d), d.name, word(d), last);
function thingRow(t, last) {
  const d = BY.get(t.head);
  if (!t.cluster) return deviceRow(d, last);
  return link(to("device", t.head), artOf(d), true, `${t.cluster.names.length} devices went quiet together`,
    `<span class="bad">${t.cluster.lead ? `Start with ${esc(t.cluster.lead)}` : `At ${since(t.cluster.since)}`}</span>`, last);
}
const thingRows = (list, max = 8) => list.slice(0, max).map((t, i) => thingRow(t, i === Math.min(list.length, max) - 1)).join("") +
  (list.length > max ? `<p class="q">${list.length - max} more are marked in the picture.</p>` : "");

function groupList() {
  const kinds = Object.keys(PLACES);
  if (kinds.length < 2) return "";
  return `<div class="groups"><h2>Look around</h2>${kinds.map(k => {
    const all = PLACES[k].devices, things = THINGS.filter(t => BY.get(t.head).kind === k).length;
    return `<a href="${to("group", k)}">${small(GROUPS[k][1])}<span>${GROUPS[k][0].replace("Wi-Fi", "Wi&#8209;Fi")}<small>${things ? `<span class="bad">${things} need${things === 1 ? "s" : ""} you</span>` : plural(all.length, "device")}</small></span></a>`;
  }).join("")}</div>`;
}

/* Questions and warnings above everything else (admins only) */
function notices() {
  const s = NET.status;
  if (!s) return "";
  const box = (html, alarm) => `<div class="notice act ${alarm ? "alarm" : ""}">${html}</div>`;
  return NET.system.map(p => box(`<b class="t">The log or the incident list was changed outside this program</b><p>${esc(p.wrong)}</p><a class="second" href="#/settings/log">Look at it</a>`, true)).join("") +
    (s.log_ok === false && !NET.system.length ? box(`<b class="t">The log has a problem</b><a class="second" href="#/settings/log">Look at it</a>`, true) : "") +
    NET.moves.map(m => box(`<b class="t">Did ${esc(m.name)} move?</b><p>It stopped answering at ${esc(m.old_ip)}, but the same network card (${esc(m.mac)}) now answers at <b>${esc(m.new_ip)}</b>. Say yes only if you expected this: a network card's number can be copied.</p>
      <div class="two"><button class="main" data-move="yes" data-name="${esc(m.name)}" data-ip="${esc(m.new_ip)}">Use the new address</button><button class="second" data-move="no" data-name="${esc(m.name)}" data-ip="${esc(m.new_ip)}">Keep the old one</button></div>`)).join("") +
    (!s.consent && DEVICES.length ? box(consentForm(s)) : "") +
    (s.nmap ? "" : box(`<b class="t">I cannot scan for risks</b><p>The program nmap was not found on the monitoring PC. Get it from nmap.org.</p>`, true)) +
    s.messages.filter(m => m.error).slice(0, 3).map(m => box(`<p>${esc(m.text)}</p>`, true)).join("") +
    (s.paused ? box(`<b class="t">Monitoring is paused</b><p>Nothing is checked, so what you see may be old.</p><button class="main" data-pause="no">Resume</button>`, true) : "");
}
const consentForm = s => `<b class="t">Scanning for risks is off</b><p style="white-space:pre-line">${esc(s.consent_text)}</p>
  <label class="t"><input type="checkbox" data-agree>I own these devices or have written permission to test them.</label><button class="main" data-consent>Allow scanning</button>`;
const pulse = () => !NET.status ? "" : `<p class="q act">${NET.status.last_round ? `Last checked at ${clockOf(NET.status.last_round)}, every ${NET.status.every} seconds.` : "The first check is running."} <button class="link" data-check ${NET.status.paused ? "disabled" : ""}>Check all now</button></p>`;

function homeText() {
  if (!DEVICES.length) return `<h1>Let us find your devices</h1><p>${ADMIN ? "I do not watch anything yet. I can look around on this PC's own network, or you type the devices in yourself." : "No devices are being watched yet."}</p>${ADMIN ? '<div class="two"><a class="main" href="#/settings/find">Find devices</a><a class="second" href="#/settings/list">Type them in</a></div>' + notices() : ""}`;
  const n = THINGS.length, fine = DEVICES.filter(d => d.state === "ok" && (!ADMIN || scanned(d))).length;
  const unknown = DEVICES.filter(d => !isBad(d)).length - fine;
  const rest = `${fine === DEVICES.length ? `All ${fine}` : fine} of your ${DEVICES.length} devices ${fine === 1 ? "is" : "are"} fine`.replace(/^All (\d+) of your \1 devices (is|are)/, `All $1 devices are`);
  const about = !fine && unknown === DEVICES.length ? `I do not know enough about your ${plural(DEVICES.length, "device")} yet.` : `${rest}${unknown ? `, and I do not know enough about ${unknown} yet` : ""}.`;
  if (n) return notices() + `<h1>${count(n)} ${n === 1 ? "thing needs" : "things need"} ${ADMIN ? "you" : "attention"}</h1><p>${ADMIN ? "Start at the top. I will walk you through it." : "These do not answer. Tell the person who looks after your network."}</p>${thingRows(THINGS)}<p class="q">${about}</p>${pulse()}${groupList()}`;
  const quiet = fine === DEVICES.length;
  return notices() + `<h1>${quiet ? "Everything is fine" : fine ? "Nothing needs you now" : "Getting to know your network"}</h1><p>${about} I tell you here when something changes.</p>${pulse()}${groupList()}`;
}

function groupText(kind) {
  const all = PLACES[kind].devices, list = THINGS.filter(t => BY.get(t.head).kind === kind), n = list.length;
  const calmOnes = all.filter(d => !isBad(d)), some = calmOnes.slice(0, 6);
  return `<h1>${GROUPS[kind][0]}</h1><p>${plural(all.length, "device")} here. ${n ? `${count(n)} ${n === 1 ? "thing needs" : "things need"} ${ADMIN ? "you" : "attention"}.` : "Nothing needs you."}</p>${thingRows(list)}
    ${all.length <= 8 ? calmOnes.map((d, i) => deviceRow(d, i === calmOnes.length - 1)).join("") : `<p class="q">Pick any device in the picture to see how it is doing.</p>`}`;
}

function foundText(query) {
  const hits = DEVICES.filter(d => matches(d, query));
  return `<h1 class="s">${hits.length ? `${plural(hits.length, "device")} found` : "Nothing found"}</h1>${hits.slice(0, 8).map((d, i) => deviceRow(d, i === Math.min(hits.length, 8) - 1)).join("")}
    <p class="q">${hits.length > 8 ? `${hits.length - 8} more light up in the picture. Type a little more to find one.` : hits.length ? "" : `Try a shorter word${ADMIN ? ", such as camera, or a part of the address" : ""}.`}</p>`;
}
const matches = (d, q) => [d.name, d.ip, d.type, ADMIN ? GROUPS[d.kind][0] : ""].some(text => (text || "").toLowerCase().includes(q));
const query = () => $("#find").value.trim().toLowerCase();

/* ---- the map: every group is a patch of honeycomb round the eye. The patches move outwards until nothing overlaps. */
function layout() {
  PLACES = {};
  SPOT = new Map();
  for (const k in GROUPS) {
    const devices = DEVICES.filter(d => d.kind === k);
    if (devices.length) PLACES[k] = { kind: k, devices };
  }
  const cells = [];
  for (let r = -9; r <= 9; r++) for (let c = -12; c <= 12; c++) {
    const x = (c + (r & 1 ? .5 : 0)) * TILE_W, y = r * TILE_H;
    cells.push([x, y, (x / 1.3) ** 2 + y * y + x * .01]);
  }
  cells.sort((a, b) => a[2] - b[2]);
  const kinds = Object.keys(PLACES), taken = [{ x: -215, y: -185, w: 430, h: 370 }];                // the eye
  for (const k of kinds) {
    const g = PLACES[k];
    g.cells = cells.slice(0, g.devices.length).sort((a, b) => a[1] - b[1] || a[0] - b[0]);
    const xs = g.cells.map(c => c[0]), ys = g.cells.map(c => c[1]);
    g.left = Math.min(...xs) - 74; g.top = Math.min(...ys) - 90;
    g.w = Math.max(...xs) + 74 - g.left; g.h = Math.max(...ys) + 92 - g.top;
  }
  for (const g of Object.values(PLACES).sort((a, b) => b.devices.length - a.devices.length)) {
    const way = (180 + kinds.indexOf(g.kind) * 360 / kinds.length) * Math.PI / 180, wide = Math.max(g.w, 440), room = 30;
    for (let far = 0; ; far += 20) {
      const cx = Math.cos(way) * far * 1.4, cy = Math.sin(way) * far;
      const box = { x: cx - wide / 2 - room / 2, y: cy - g.h / 2 - room / 2, w: wide + room, h: g.h + 78 + room };          // 78: the name below
      if (taken.some(t => box.x < t.x + t.w && t.x < box.x + box.w && box.y < t.y + t.h && t.y < box.y + box.h)) continue;
      taken.push(box);
      Object.assign(g, { cx, cy, x: cx - g.w / 2, y: cy - g.h / 2 });
      break;
    }
    const dx = g.x - g.left, dy = g.y - g.top;
    g.devices.forEach((d, i) => SPOT.set(d.name, [g.cells[i][0] + dx, g.cells[i][1] + dy]));
  }
  const x0 = Math.min(...taken.map(t => t.x)), y0 = Math.min(...taken.map(t => t.y));
  BOX = [x0, y0, Math.max(...taken.map(t => t.x + t.w)) - x0, Math.max(...taken.map(t => t.y + t.h)) - y0];
}

function drawDevice(d, g) {
  const [x, y] = SPOT.get(d.name), up = stands(d), wave = Math.round(Math.hypot(x - g.cx, y - g.cy) * .7);
  return `<g class="dev" data-name="${esc(d.name)}" ${button} aria-label="${esc(d.name)}${isBad(d) ? ", needs you" : ""}" transform="translate(${x} ${y})"><title>${esc(d.name)}</title><g class="lift" style="--w:${wave}ms"><g transform="translate(0 ${up ? -8 : 0})">
    ${tile(TILE_R, up ? 12 : 14, up)}<g class="body">${drawing(artOf(d), 70, -46, sleeping(d))}</g><text class="name" style="--c:${d.name.length}" y="34">${esc(d.name)}</text></g></g>
    ${up ? `<g transform="translate(43 -50)"><g class="pin"><circle class="ring" r="15" fill="none" stroke="var(--pin)" stroke-width="4"/>${mark(0, 0)}</g></g>` : ""}</g>`;
}

/* Draws the map again, but only when something on it is different. Devices that changed place glide there. */
function draw() {
  const now = JSON.stringify([DEVICES.map(d => [d.name, d.kind, d.type, d.state, sleeping(d), stands(d)]), NET.status?.paused]);
  if (now === drawn) return false;
  const before = new Map(SPOT), first = !drawn;
  drawn = now;
  layout();
  const world = $("#world");
  world.innerHTML = `<rect x="-6000" y="-6000" width="12000" height="12000" fill="url(#hx)" pointer-events="none"/>` +
    Object.values(PLACES).map(g => cable(EYE_AT, [g.cx, g.cy])).join("") +
    Object.values(PLACES).map(g => {
      const n = THINGS.filter(t => BY.get(t.head).kind === g.kind).length;
      return `<g class="grp" data-kind="${g.kind}" ${button} aria-label="${GROUPS[g.kind][0]}, ${plural(g.devices.length, "device")}${n ? `, ${n} need you` : ""}">
        <rect class="edge" x="${g.x}" y="${g.y}" width="${g.w}" height="${g.h}" rx="80" fill="none" pointer-events="all"/>${g.devices.map(d => drawDevice(d, g)).join("")}
        <g transform="translate(${g.cx} ${g.y + g.h + 44})"><g class="title pin"><text>${GROUPS[g.kind][0]}, ${g.devices.length}</text></g></g></g>`;
    }).join("") + eyeAt(EYE_AT, 1.95, "map");
  document.body.classList.toggle("paused", !!NET.status?.paused);
  if (!first && !calm()) for (const [name, [x, y]] of SPOT) {
    const old = before.get(name);
    if (old && Math.hypot(old[0] - x, old[1] - y) > 2) devOnMap(name).animate([{ transform: `translate(${old[0]}px,${old[1]}px)` }, { transform: `translate(${x}px,${y}px)` }], { duration: 1100, easing: "cubic-bezier(.6,.02,.18,1)" });
  }
  return true;
}
const devOnMap = name => $(`#world .dev[data-name="${CSS.escape(name)}"]`);

/* Moves the camera: the whole network, one group, or one device. */
function camera(jump) {
  const map = $("#map"), W = map.clientWidth, H = map.clientHeight, world = $("#world");
  if (!W || !NET) return;
  const [what, id] = AT.page === "net" ? AT.rest : [], device = what === "device" && BY.get(id), kind = device ? device.kind : what === "group" ? id : "";
  let x = BOX[0] + BOX[2] / 2, y = BOX[1] + BOX[3] / 2, s = Math.min(W / (BOX[2] + 60), H / (BOX[3] + 60), 1.15);
  if (device) { [x, y] = SPOT.get(id); s = Math.min(W / 230, H / 230, 3.4); }
  else if (PLACES[kind]) { const g = PLACES[kind]; x = g.cx; y = g.cy; s = Math.min(W / (g.w + 60), H / (g.h + 60), 2); }
  world.classList.toggle("still", !!jump);
  $("#svg").setAttribute("viewBox", `0 0 ${W} ${H}`);
  world.style.transform = `translate(${W / 2 - x * s}px,${H / 2 - y * s}px) scale(${s})`;
  world.style.setProperty("--k", Math.min(3.4, Math.max(1, 1 / s)));
  world.style.setProperty("--nf", Math.min(14, 18 / s) + "px");
  world.classList.toggle("far", s < .8);              // too small to read
  world.classList.toggle("home", !kind);
  world.classList.toggle("near", !!kind);
  for (const g of $$("#world .grp")) {
    const open = g.dataset.kind === kind || Object.keys(PLACES).length === 1;
    g.classList.toggle("open", open);
    g.setAttribute("tabindex", kind ? -1 : 0);
    for (const d of g.querySelectorAll(".dev")) {
      d.setAttribute("tabindex", open ? 0 : -1);
      d.classList.toggle("picked", !!device && d.dataset.name === id);
    }
  }
  lookAt("map", EYE_AT, kind ? [x, y] : THINGS.length ? SPOT.get(THINGS[0].head) : null);
  if (jump) requestAnimationFrame(() => requestAnimationFrame(() => world.classList.remove("still")));
}

/* While nobody does anything, the eye looks at one group after the other and its tiles ripple. */
let turn = 0;
setInterval(() => {
  const kinds = Object.keys(PLACES);
  if (AT.page !== "net" || AT.rest.length || onPhone() || document.hidden || calm() || query() || !kinds.length || NET.status?.paused) return;
  const g = PLACES[kinds[turn++ % kinds.length]];
  lookAt("map", EYE_AT, [g.cx, g.cy]);
  for (const e of $$(`#world .grp[data-kind=${g.kind}] .dev`)) {
    const [x, y] = SPOT.get(e.dataset.name);
    e.querySelector(".lift").animate([{ transform: "none" }, { transform: "translateY(-13px)" }, { transform: "none" }], { duration: 620, delay: 50 + Math.hypot(x, y) * .7, easing: "ease-in-out" });
  }
  setTimeout(() => { if (AT.page === "net" && !AT.rest.length) lookAt("map", EYE_AT, THINGS.length ? SPOT.get(THINGS[0].head) : null); }, 2100);
}, 4200);

/* ---- the picture above the text on a phone */
function phonePicture() {
  const [what, id] = AT.rest, kinds = Object.keys(PLACES);
  if (query() || !kinds.length || what === "group" && !PLACES[id]) return "";
  const frame = (box, label, inside) => `<div class="hero"><svg class="pic" viewBox="${box.join(" ")}" aria-label="${label}"><rect x="${box[0]}" y="${box[1]}" width="${box[2]}" height="${box[3]}" fill="url(#hx2)"/>${inside}</svg></div>`;
  if (what === "device") {
    const d = BY.get(id);
    return frame([-190, -92, 380, 192], "", `<g class="lift">${tile(76, 14, isBad(d))}${drawing(artOf(d), 92, -46, sleeping(d))}${isBad(d) ? mark(50, -48, 1.2) : ""}</g>`);
  }
  if (what !== "group" && kinds.length > 1) {
    const spots = [[-54, -94], [54, -94], [108, 0], [54, 94], [-54, 94], [-108, 0], [0, 188]], low = kinds.length > 6;
    return frame([-190, -172, 380, low ? 444 : 350], "Your network", `<path d="${hex(60, 8)}" fill="var(--e3)"/><path d="${hex(60)}" fill="var(--bg)" stroke="var(--e1)" stroke-width="4"/><g transform="scale(.52)">${eye("phone")}</g>` + kinds.map((k, i) => {
      const n = THINGS.filter(t => BY.get(t.head).kind === k).length, name = { network: "Wi-Fi", phone: "Phones, TVs", other: "Others" }[k] || GROUPS[k][0];
      return `<g data-to="${to("group", k)}" ${button} aria-label="${GROUPS[k][0]}, ${plural(PLACES[k].devices.length, "device")}${n ? `, ${n} need you` : ""}" transform="translate(${spots[i]})"><g class="lift" style="--w:${i * 60}ms">${tile(58, 10, false)}${drawing(GROUPS[k][1], 54, -42)}<text y="22" font-size="13">${name}</text><text y="38" font-size="13" style="font-weight:400">${PLACES[k].devices.length}</text>${n ? mark(34, -37) : ""}</g></g>`;
    }).join(""));
  }
  const devices = [...PLACES[what === "group" ? id : kinds[0]].devices].sort((a, b) => isBad(b) - isBad(a)), spots = devices.map((_, i) => {
    const row = Math.floor(i / 3);
    return [(i % 3 - 1) * TILE_W + (row % 2 ? TILE_W / 4 : -TILE_W / 4), row * TILE_H];
  });
  return frame([-200, -78, 400, spots.at(-1)[1] + 170], "Devices", devices.map((d, i) => `<g data-to="${esc(to("device", d.name))}" ${button} aria-label="${esc(d.name)}" transform="translate(${spots[i]})"><g class="lift" style="--w:${Math.min(i * 28, 700)}ms">${tile(63, 14, stands(d))}${drawing(artOf(d), 64, -44, sleeping(d))}<text y="31" font-size="${d.name.length > 14 ? 9.5 : 11.5}">${esc(d.name)}</text>${stands(d) ? mark(38, -38) : ""}</g></g>`).join(""));
}

/* ---- putting it together */
function tell(dir = "") {
  if (AT.page !== "net" || !NET) return;
  const [what, id] = AT.rest, home = [to(), "Your network"], d = BY.get(id);
  let html, where = crumbs("Your network");
  if (query()) html = foundText(query());
  else if (what === "group" && PLACES[id]) { html = groupText(id); where = crumbs(home, GROUPS[id][0]); }
  else if (what === "device" && d) { html = deviceText(d); where = Object.keys(PLACES).length > 1 ? crumbs(home, [to("group", d.kind), GROUPS[d.kind][0]], d.name) : crumbs(home, d.name); }
  else if (what) { html = `<h1 class="s">${what === "device" ? "This device is not in your list" : "There is nothing here"}</h1><p><a class="main" href="#/">Back to the start</a></p>`; where = crumbs(home); }
  else html = homeText();
  if (!dir) document.body.classList.add("quietly");
  const many = onPhone() && what !== "device" && (PLACES[what === "group" ? id : Object.keys(PLACES).length === 1 ? Object.keys(PLACES)[0] : ""]?.devices.length > 12);
  side(many ? html + phonePicture() : phonePicture() + html, where, dir);          // a long picture goes below what matters
}

PAGES.net = {
  show(rest, dir) {
    if (!NET) return;
    if (rest[0] === "device") openDevice(rest[1]);
    camera(!$("#world").style.transform || PAGES.net.hidden);
    PAGES.net.hidden = false;
    tell(dir);
  },
  up: () => AT.rest[0] === "device" && Object.keys(PLACES).length > 1 && BY.has(AT.rest[1]) ? to("group", BY.get(AT.rest[1]).kind) : to(),
  /* new data came in */
  fresh() {
    DEVICES = NET.rows.map(r => ({ ip: "", type: "", kind: "all", problems: [], ...r }));
    for (const d of DEVICES) d.state = stateOf(d);
    BY = new Map(DEVICES.map(d => [d.name, d]));
    THINGS = things();
    if (typeof judge === "function") judge();
    const changed = draw();
    if (changed) { camera(true); search(true); }
    tell();
    $("#find").placeholder = DEVICES.length > 1 && !onPhone() ? `Find one of ${DEVICES.length} devices` : "Find a device";
    document.title = THINGS.length ? `(${THINGS.length}) Network Monitor` : "Network Monitor";
    say();
  },
  search: () => { search(); tell("fwd"); },
  waiting: () => typeof CHECKING !== "undefined" && !!CHECKING
};

/* Messages of the engine that are no error are shown once, when they are new. */
let said = null;
function say() {
  const texts = (NET.status?.messages || []).filter(m => !m.error).map(m => m.text);
  if (said) { const fresh = texts.find(t => !said.includes(t)); if (fresh) toast(fresh); }
  said = texts;
}

function search(quietly) {
  const q = query();
  $("#world").classList.toggle("finding", !!q);
  for (const e of $$("#world .dev")) e.classList.toggle("hit", !!q && matches(BY.get(e.dataset.name), q));
  if (!quietly && q && AT.page !== "net") { const text = $("#find").value; history.pushState(null, "", to()); route(); $("#find").value = text; search(true); }
}
$("#find").addEventListener("input", () => {
  if (!NET) return;
  if (AT.rest.length && AT.page === "net") { const text = $("#find").value; history.pushState(null, "", to()); route(); $("#find").value = text; }
  search();
  tell("");
});

document.addEventListener("click", e => {
  const at = q => e.target.closest(q), d = at("#world .dev"), g = at("#world .grp");
  let b;
  if (d && ($("#world").classList.contains("finding") ? d.classList.contains("hit") : g.classList.contains("open") || stands(BY.get(d.dataset.name)))) location.hash = to("device", d.dataset.name);
  else if (g) location.hash = Object.keys(PLACES).length > 1 || !d ? to("group", g.dataset.kind) : to("device", d.dataset.name);
  else if (at("#map") && AT.rest.length) location.hash = PAGES.net.up();
  if (b = at("[data-check]")) press(b, "/admin/check", {}, () => setTimeout(refresh, 1500));
  if (b = at("[data-pause]")) press(b, "/admin/pause", { paused: b.dataset.pause }, () => refresh(false));
  if (b = at("[data-move]")) press(b, "/admin/move", { name: b.dataset.name, new_ip: b.dataset.ip, answer: b.dataset.move }, () => refresh(false));
  if (b = at("[data-consent]")) {
    const tick = b.parentElement.querySelector("[data-agree]");
    press(b, "/admin/allow-scans", tick.checked ? { agree: "yes" } : {}, () => { tick.checked = false; return refresh(false); });
  }
});
new ResizeObserver(() => { camera(true); }).observe($("#map"));
let wasPhone = onPhone();
addEventListener("resize", () => { if (onPhone() !== wasPhone) { wasPhone = onPhone(); route(); } });
