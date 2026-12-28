/* One device: what is wrong, why it matters, how to fix it, and "check again", which starts a real check and waits for its answer. */
"use strict";

const STEPS = ["What is wrong", "Why it matters", "How to fix it"];
let STEP = 0, PICKED = "", OPENED = "";   // the step, the problem (its type) and the device that are shown
let CHECKING = null;                    // {name, type, kind, asked, since}: a check that somebody waits for
let RESULT = null;                      // {name, type, fixed, text}: how the last one ended
const DETAILS = new Map();              // name -> {stamp, data}: what the scans found, from /api/device
let DAYS = 7;

const outageOf = (d, p) => p.sort === "quiet" ? clusterOf(d.name) : null;
/* A service has to be looked for by the scan that found it; whether a device answers is a ping. */
const checkOf = p => ["Quick", "Deep", "UDP"].includes(p.found) ? p.found : "Ping";
const TAKES = { Ping: "This takes a few seconds.", Quick: "This takes about half a minute.", Deep: "This is a deep scan, so it takes a few minutes.", UDP: "This scan is slow. It can take a few minutes." };

function openDevice(name) {
  if (name !== OPENED) { OPENED = name; STEP = 0; PICKED = ""; if (RESULT && RESULT.name !== name) RESULT = null; }
  loadDetails(BY.get(name));
}

async function loadDetails(d) {
  if (!ADMIN || !d) return;
  const stamp = JSON.stringify([d.scans, d.problems.length]), known = DETAILS.get(d.name);
  if (known && known.stamp === stamp) return;
  DETAILS.set(d.name, { stamp, data: known?.data });        // the old answer stays until the new one is here
  try {
    DETAILS.set(d.name, { stamp, data: await get("/api/device", { name: d.name }, true) });
    if (AT.rest[1] === d.name) tell();
  } catch { DETAILS.delete(d.name); }
}

function deviceText(d) {
  loadDetails(d);
  if (!ADMIN) {
    const text = { ok: "It answers.", off: "It does not answer right now. Tell the person who looks after your network.", wait: "The first check runs in a few seconds." };
    return `<h1 class="s">${esc(d.name)} ${{ ok: "is fine", off: "does not answer", wait: "was not checked yet" }[d.state]}</h1><p>${text[d.state]}</p><p class="q">${d.time === "never" ? "" : `Last checked at ${since(d.time)}.`}</p>`;
  }
  const result = RESULT?.name === d.name ? RESULT : null, p = d.problems.find(x => x.type === PICKED) || d.problems[0];
  if (result?.fixed) return `<h1 class="s">${esc(result.text)}</h1><p>I checked it again just now, and the problem is gone.</p><div class="two">${d.problems.length ? `<button class="main" data-next>See the other ${d.problems.length === 1 ? "problem" : "problems"}</button>` : ""}<a class="${d.problems.length ? "second" : "main"}" href="#/">${THINGS.length ? "Back to what is left" : "Back to the start"}</a></div>${about(d)}`;
  if (!p) return fineText(d) + about(d);
  const chips = d.problems.length > 1 ? `<div class="chips" role="group" aria-label="Problems">${d.problems.map(x => `<button data-focus="p-${esc(x.type)}" data-problem="${esc(x.type)}" aria-pressed="${x === p}">${esc(x.short)}</button>`).join("")}</div>` : "";
  return chips + problemText(d, p, result) + about(d);
}

function fineText(d) {
  if (d.busy) return `<h1 class="s">I am scanning ${esc(d.name)}</h1><p>The ${esc(d.busy)} scan is running. The result shows here by itself.</p>`;
  if (d.status === "not_checked") return `<h1 class="s">Getting to know ${esc(d.name)}</h1><p>${NET.status.paused ? "Monitoring is paused, so I do not check it." : "The first check runs in a few seconds."}</p>`;
  if (sleeping(d)) return `<h1 class="s">${esc(d.name)} did not answer the last check</h1><p>One missed check is normal. After three in a row I report it.</p>`;
  if (!scanned(d)) return `<h1 class="s">${esc(d.name)} answers</h1><p>${scanFailed(d) ? "The last scan could not finish, so I do not know whether it is safe. I try again by myself." : NET.status.consent ? "I have not scanned it for risks yet. That happens by itself soon." : "I do not know whether it is safe, because scanning for risks is off."}</p>`;
  const shown = [...new Set([...(DETAILS.get(d.name)?.data?.shown?.findings || []), ...(DETAILS.get(d.name)?.data?.udp?.findings || [])])], look = shown.filter(f => f.risk !== "Low").length;
  return `<h1 class="s">${esc(d.name)} is fine</h1><p>It answers, and nothing on it needs you.${look ? ` The scans still found ${plural(look, "thing")} worth knowing. You see ${look === 1 ? "it" : "them"} below.` : ""}</p>`;
}

/* the three steps of one problem */
function problemText(d, p, result) {
  const cluster = outageOf(d, p), waits = CHECKING?.name === d.name && CHECKING.type === p.type;
  let title = p.title, wrong = `<p>${esc(p.wrong)}</p>${p.sure ? `<p class="q">${esc(p.sure)}</p>` : ""}`, why = `<p>${esc(p.why)}</p>`, fix = p.fix.map(esc);
  if (cluster) {
    const others = cluster.names.filter(n => n !== d.name);
    title = `${cluster.names.length} devices went quiet together`;
    wrong = `<p>At ${since(cluster.since)}, ${esc(d.name)} and ${others.length > 4 ? `${others.length} others` : others.map(esc).join(", ")} stopped answering within a minute.</p>`;
    why = `<p>When devices go quiet together, they probably share one cause: usually the box that connects them. This is my best guess. I cannot see the cables.</p>`;
    fix = [cluster.lead && cluster.lead !== d.name ? `Look at <a href="${esc(to("device", cluster.lead))}">${esc(cluster.lead)}</a> first. It connects devices and went quiet too.` : cluster.lead ? "This box connects devices, so start here. Is it switched on?" : "Which switch or Wi-Fi box do they share? Is it switched on?",
      "Unplug that box, wait ten seconds, and plug it in again.", "Still quiet? Follow the cable to the next box."];
  }
  const names = ["What is wrong", "What could happen", "What to do"], accept = p.sort === "change" && checkOf(p) !== "Ping";
  const steps = `<div class="steps">${STEPS.map((t, i) => `<button data-focus="s${i}" data-step="${i}" class="${i === STEP ? "on" : i < STEP ? "was" : ""}" ${i === STEP ? 'aria-current="step"' : ""}>${t}</button>`).join("")}</div>`;
  const refs = p.refs.map(r => `<br><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.text)}</a>`).join("");
  if (STEP === 0) return `${steps}<h1 class="s">${esc(title)}</h1>${wrong}<p class="q">Since ${since(p.since)}. Severity: ${esc(p.severity)}.</p><button class="main" data-focus="next" data-step="1">Why does it matter?</button>`;
  if (STEP === 1) return `${steps}<h1 class="s">${names[1]}</h1>${why}${refs ? `<p class="q">Read more:${refs}</p>` : ""}<button class="main" data-focus="next" data-step="2">Show me how to fix it</button>`;
  const list = fix.length > 1 ? `<ol>${fix.map(f => `<li>${f}</li>`).join("")}</ol>` : `<p>${fix[0] || "Ask the person who looks after this device."}</p>`;
  const slow = waits && Date.now() - CHECKING.since > 180000;
  return `${steps}<h1 class="s">${names[2]}</h1>${list}<div class="act"><div class="two"><button class="main ${waits ? "working" : ""}" data-again ${waits || CHECKING ? "disabled" : ""}>${waits ? "Checking" : "I did it, check again"}</button>
    ${accept ? `<button class="second" data-accept="${esc(checkOf(p))}">This is normal</button>` : ""}</div></div>
    ${waits ? `<p class="q">${slow ? "This takes longer than usual. I keep waiting." : TAKES[checkOf(p)]}</p>` : result && result.type === p.type ? `<p class="bad" role="status">${esc(result.text)}</p>` : ""}
    ${accept ? `<p class="q">"This is normal" accepts everything new that the ${esc(checkOf(p))} scan found on this device. Risks stay.</p>` : ""}`;
}

/* ---- check again: the answer only counts when the check began after the button was pressed */
function judge() {
  const c = CHECKING, d = c && BY.get(c.name);
  if (!c || !c.asked) return;
  if (!d) { CHECKING = null; return; }
  const [when, worked] = c.kind === "Ping" ? [d.time, true] : d.scans[c.kind] || ["", false];
  const ready = !d.busy && when !== "never" && (c.kind === "Ping" ? when > c.asked : when >= c.asked) && (c.kind !== "Ping" || NET.status.last_round >= when);
  if (!ready) return;
  if (!c.done) { c.done = true; return; }            // the incident list follows a moment after the check: look once more
  CHECKING = null;
  const still = d.problems.some(p => p.type === c.type);
  if (still) RESULT = { name: c.name, type: c.type, fixed: false, text: !worked ? "The scan could not finish, so I do not know yet. Try again in a moment." : c.kind === "Ping" ? "It still does not answer." : "I looked again, and it is still there." };
  else {
    RESULT = { name: c.name, type: c.type, fixed: true, text: c.kind === "Ping" ? `${c.name} is back` : "That is fixed. Well done." };
    setTimeout(() => devOnMap(c.name)?.querySelector(".body").classList.add("fixed"), 300);
  }
  if (AT.rest[1] !== c.name) toast(`${c.name}: ${RESULT.text}`);
}

/* ---- everything else about a device, folded away */
const finding = f => `<div class="finding"><b>${esc(f.title)}</b><span class="${esc(f.risk)}">${esc(f.risk === "Unverified" ? "Unknown" : f.risk)} risk</span>, ${esc((f.where || "Port " + f.port).toLowerCase().replace("udp", "UDP"))}
  <small>Why it matters: ${esc(f.meaning)}</small><small>What to do: ${esc(f.action)}</small>${f.sure ? `<small>How sure: ${esc(f.sure)}</small>` : ""}${(f.references || []).map(r => `<small><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.text)}</a></small>`).join("")}</div>`;
const scanResult = r => `<p>${esc(r.summary)}</p>${r.problem ? `<p class="bad">${esc(r.problem)}</p>` : ""}${r.scan.note ? `<p class="q">${esc(r.scan.note)}</p>` : ""}${r.findings.map(finding).join("")}
  <p class="q">${r.scan_type} scan, ${since(r.scan.scanned_at)}.${r.scan.status === "ok" ? ` <button class="link" data-accept="${r.scan_type}" title="Closes the messages about changes. Risks stay.">Treat all of it as normal</button>` : ""}</p>`;

function numbers(n) {
  return `<div class="chips" role="group" aria-label="Period">${[7, 30].map(x => `<button data-focus="d${x}" data-days="${x}" aria-pressed="${x === DAYS}">${x} days</button>`).join("")}</div>
    <p>${n.total ? `${plural(n.total, "incident")}, ${n.open} still open. That is ${esc(n.compare.replace(/^same/, "the same"))}.` : "Nothing happened."}</p>
    <div class="bars" aria-hidden="true">${n.chart.map(c => `<span title="${esc(c.full)}: ${c.count}">${c.count ? `<b>${c.count}</b>` : ""}<i class="${c.count ? "" : "none"}" style="height:${c.pct * .75}%"></i>${n.days === 7 ? esc(c.label.split(" ")[0]) : ""}</span>`).join("")}</div>
    <dl class="facts"><dt>Time answering</dt><dd>${n.downtime.available}% (away for ${esc(n.downtime.text)})</dd><dt>Usually over after</dt><dd>${esc(n.average)}</dd></dl>`;
}

function about(d) {
  const data = DETAILS.get(d.name)?.data, scan = data?.shown?.scan || {}, facts = [["Address", d.ip], ["Kind", GROUPS[d.kind][2] + (d.chosen ? "" : ", a guess from the scan")], ["Looks like", d.type.replace("Likely ", "")],
    ["Maker", scan.vendor], ["Network card", scan.mac], ["System", scan.os_guess], ["Last answer check", d.time === "never" ? "not yet" : since(d.time)],
    ...Object.entries(d.scans).map(([kind, [when, worked]]) => [`${kind} scan`, since(when) + (worked ? "" : ", did not finish")])].filter(([, v]) => v);
  const found = !data ? "" : (data.shown ? scanResult(data.shown) : `<p>Not scanned yet.</p>`) + (data.udp ? `<h2>UDP</h2>${scanResult(data.udp)}` : "") + (data.other ? more("older", `The older ${esc(data.other.scan_type)} scan`, scanResult(data.other)) : "");
  return (found ? more("found", "What the scans found", found + `<div class="act"><button class="second" data-deep="${esc(d.name)}" ${d.busy === "Deep" ? "disabled" : ""}>Look deeper</button><p class="q">The deep scan looks at more ports and at the operating system. It takes a few minutes.</p></div>`) : "") +
    (data ? more("days", "The last days", numbers(DAYS === 7 ? data.week : data.month)) : "") +
    more("facts", "Technical details", `<dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("")}</dl><p><a href="${esc(to("settings", "list", d.name))}">Change its name, address or kind</a></p>`);
}

document.addEventListener("click", e => {
  const at = q => e.target.closest(q), d = BY.get(AT.rest[1]);
  let b;
  if (AT.page !== "net" || AT.rest[0] !== "device" || !d) return;
  if (b = at("[data-step]")) { const n = +b.dataset.step, dir = n < STEP ? "bck" : "fwd"; if (n !== STEP) { STEP = n; tell(dir); } }
  else if (b = at("[data-problem]")) { PICKED = b.dataset.problem; STEP = 0; tell("fwd"); }
  else if (at("[data-next]")) { RESULT = null; PICKED = ""; STEP = 0; tell("fwd"); }
  else if (b = at("[data-days]")) { DAYS = +b.dataset.days; tell(); }
  else if (b = at("[data-deep]")) press(b, "/admin/deep-scan", { name: d.name }, () => refresh(false));
  else if (b = at("[data-accept]")) press(b, "/admin/accept", { name: d.name, kind: b.dataset.accept }, () => { STEP = 0; if (DETAILS.has(d.name)) DETAILS.get(d.name).stamp = ""; setTimeout(() => refresh(false), 700); });
  else if (b = at("[data-again]")) {
    const p = d.problems.find(x => x.type === PICKED) || d.problems[0], mine = { name: d.name, type: p.type, kind: checkOf(p), asked: "", since: Date.now() };
    RESULT = null;
    CHECKING = mine;
    press(b, "/admin/check-again", { name: d.name, kind: mine.kind }, answer => { mine.asked = answer.asked; }).then(() => {
      if (!mine.asked && CHECKING === mine) { CHECKING = null; return; }          // refused: the reason stands next to the button
      tell();
      setTimeout(() => refresh(false), 1500);
    });
  }
});
