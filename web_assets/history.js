/* History: what happened, day by day. The honeycomb on the left is a calendar: every cell is a day. */
"use strict";

let HISTORY = null, MONTH = "", SHOW = "all";       // MONTH = "2026-12", SHOW = one of KINDS_OF_EVENTS
const KINDS_OF_EVENTS = { all: "Everything", quiet: "Went quiet", risk: "Risks", change: "Changes" };
const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const weekday = day => (new Date(day + "T12:00:00").getDay() + 6) % 7;                         // 0 = Monday
const pad = n => String(n).padStart(2, "0");
const nextMonth = (month, by) => { const n = +month.slice(0, 4) * 12 + +month.slice(5) - 1 + by; return `${Math.floor(n / 12)}-${pad(n % 12 + 1)}`; };
const daysIn = month => new Date(+month.slice(0, 4), +month.slice(5), 0).getDate();
const eventsIn = (month, show = SHOW) => HISTORY.events.filter(e => e.at.startsWith(month) && (show === "all" || e.sort === show));

function calendar() {
  const first = weekday(MONTH + "-01"), today = dayOf(NOW), rows = Math.ceil((first + daysIn(MONTH)) / 7);
  const cell = n => {
    const day = `${MONTH}-${pad(n)}`, list = eventsIn(MONTH, "all").filter(e => dayOf(e.at) === day), i = first + n - 1, row = Math.floor(i / 7), later = day > today;
    const fill = later ? "none" : list.length > 1 ? "var(--pur)" : list.length ? "color-mix(in oklab,var(--pur) 45%,var(--line))" : "var(--line)";
    return `<g ${later ? 'aria-hidden="true"' : `data-day="${day}" ${button} aria-label="${dayText(day)}, ${list.length ? plural(list.length, "thing") : "nothing"} happened"`} transform="translate(${i % 7 * 43 + (row % 2 ? 21.5 : 0) + 24} ${row * 38 + 46})">
      <path d="${hex(23)}" fill="${fill}" stroke="${day === today ? "var(--pur)" : "var(--mu)"}" stroke-width="${day === today ? 3 : later ? 1 : 0}" ${later ? 'stroke-dasharray="3 4"' : ""}/><text y="5" style="fill:${later ? "var(--mu)" : list.length > 1 ? "var(--on)" : "var(--ink)"}">${n}</text>${list.some(e => e.open.length) ? '<circle cx="14" cy="-15" r="6" fill="var(--pin)" stroke="var(--panel)" stroke-width="2"/>' : ""}</g>`;
  };
  return `<svg class="comb" viewBox="0 0 330 ${rows * 38 + 34}" aria-label="${MONTHS[+MONTH.slice(5) - 1]}, day by day">${[..."MTWTFSS"].map((d, i) => `<text class="wd" x="${i * 43 + 24}" y="12">${d}</text>`).join("")}${Array.from({ length: daysIn(MONTH) }, (_, i) => cell(i + 1)).join("")}</svg>`;
}

function historyText() {
  const open = HISTORY.events.filter(e => e.open.length), here = eventsIn(MONTH, "all"), name = MONTHS[+MONTH.slice(5) - 1], week = HISTORY.week;
  const oldest = HISTORY.events.length ? HISTORY.events.at(-1).at.slice(0, 7) : MONTH;
  const list = (title, items) => items.length ? `<dt>${title}</dt><dd>${items.map(([what, n]) => `${esc(what)} ${n}`).join(", ")}</dd>` : "";
  return `<h1>${open.length ? `${count(open.length)} ${open.length === 1 ? "thing is" : "things are"} still open` : "Nothing is open"}</h1>
    <p>In ${name}, ${here.length ? `${plural(here.length, "thing")} happened, and ${here.filter(e => !e.open.length).length} of them ${here.filter(e => !e.open.length).length === 1 ? "is" : "are"} over` : "nothing happened"}.</p>
    <div class="month"><button data-focus="m-" data-month="${nextMonth(MONTH, -1)}" aria-label="The month before" ${MONTH <= oldest ? "disabled" : ""}>&lsaquo;</button><span>${name} ${MONTH.slice(0, 4)}</span><button data-focus="m+" data-month="${nextMonth(MONTH, 1)}" aria-label="The next month" ${MONTH >= NOW.slice(0, 7) ? "disabled" : ""}>&rsaquo;</button></div>
    ${calendar()}<div class="legend"><span><i></i>calm</span><span><i class="some"></i>one</span><span><i class="many"></i>more</span><span><i class="dot"></i>still open</span></div>
    <div class="chips" role="group" aria-label="Show">${Object.entries(KINDS_OF_EVENTS).map(([k, text]) => `<button data-focus="k-${k}" data-show="${k}" aria-pressed="${SHOW === k}">${text}</button>`).join("")}</div>
    <p><a href="/admin/incidents.csv" download>Save the whole list as a file</a><br><span class="q">Things that ended more than ${HISTORY.days} days ago are only in that file.</span></p>
    ${more("week", "The last 7 days in numbers", `<dl class="facts"><dt>Incidents</dt><dd>${week.total}, ${esc(week.compare)}</dd><dt>Still open</dt><dd>${week.open}</dd><dt>Usually over after</dt><dd>${esc(week.average)}</dd>${list("Sorts", week.by_type)}${list("Severity", week.by_severity)}${list("Devices", week.by_device)}</dl>`)}`;
}

function eventCard(e, i) {
  const open = e.open.length > 0, device = e.open.find(n => BY.has(n)), many = e.names.length > 1;
  const facts = [`Severity: ${e.severity}`, e.found && `found by: ${e.found}`, e.id].filter(Boolean).join(", ");
  return `<div class="ev" style="animation-delay:${Math.min(i * 45, 500)}ms">${small(GROUPS[e.kind][1], open && e.sort === "quiet")}<button data-event aria-expanded="false"><b>${esc(e.title)}</b><small>${clockOf(e.at)}, ${open ? `<span class="bad">${many && e.open.length < e.names.length ? `${e.open.length} of them still open` : "still open"}</span>` : esc(e.ending)}</small></button>
    <div class="more"><div><p>${esc(e.text)}</p><p class="q">${esc(facts)}</p>${device ? `<a class="main" href="${esc(to("device", device))}">Show me how to fix it</a>` : e.type === "Log integrity problem" && open ? '<a class="main" href="#/settings/log">Look at the log</a>' : ""}</div></div></div>`;
}

/* the days with their cards, and one line for every row of days on which nothing happened */
function trail() {
  const list = eventsIn(MONTH), today = dayOf(NOW), last = MONTH === today.slice(0, 7) ? +today.slice(8) : daysIn(MONTH);
  if (!HISTORY.events.length) return `<p class="quiet" style="margin-left:0">Nothing has happened yet. When a device stops answering or a scan finds a risk, the story appears here.</p>`;
  const days = [...new Set(list.map(e => +e.at.slice(8, 10)))], gap = (from, down) => {
    const n = from - down + 1;
    return n > 0 && SHOW === "all" ? `<p class="quiet" data-to-day="${down}" data-from-day="${from}">${n === 1 ? "A quiet day" : `${n} quiet days`}</p>` : "";
  };
  let html = "", day = last, i = 0;
  const yesterday = new Date(new Date(today + "T12:00:00") - 86400000), before = `${yesterday.getFullYear()}-${pad(yesterday.getMonth() + 1)}-${pad(yesterday.getDate())}`;
  for (const n of days) {
    const full = `${MONTH}-${pad(n)}`;
    html += gap(day, n + 1) + `<h2 class="day" data-is="${full}">${full === today ? "Today" : full === before ? "Yesterday" : `${WEEKDAYS[weekday(full)]} ${dayText(full)}`}</h2>` + list.filter(e => dayOf(e.at) === full).map(e => eventCard(e, i++)).join("");
    day = n - 1;
  }
  return `<div class="trail">${html}${gap(day, 1) || (list.length ? "" : `<p class="quiet">Nothing of this kind in this month.</p>`)}</div>`;
}

async function loadHistory(dir) {
  try {
    HISTORY = await get("/api/history", {}, dir === "");
  } catch (e) {
    if (AT.page === "history" && dir) side(`<h1 class="s">I cannot show the history now</h1><p class="bad">${esc(e.message)}</p>`, crumbs("What happened"), dir);
    return;
  }
  NOW = HISTORY.now;
  MONTH ||= NOW.slice(0, 7);
  if (AT.page === "history") showHistory(dir);
}
function showHistory(dir) {
  const html = trail(), again = dir === "";
  side(historyText(), crumbs("What happened"), dir);
  if (again && showHistory.last === html) return;
  const opened = again ? $$(".ev.open b").map(b => b.textContent) : [];
  showHistory.last = html;
  $("#roll").innerHTML = html;
  for (const e of $$(".ev")) if (opened.includes(e.querySelector("b").textContent)) { e.classList.add("open"); e.querySelector("button").setAttribute("aria-expanded", "true"); }
  if (!again) $("#roll").scrollTop = 0;
}

PAGES.history = {
  show(rest, dir) {
    if (HISTORY) showHistory(dir); else side(`<h1 class="s">Looking it up</h1>`, crumbs("What happened"), dir);
    loadHistory(HISTORY ? "" : dir);
  },
  up: () => to()
};
setInterval(() => { if (AT.page === "history" && !document.hidden) loadHistory(""); }, 15000);

document.addEventListener("click", e => {
  const at = q => e.target.closest(q);
  let b;
  if (AT.page !== "history" || !HISTORY) return;
  if (b = at("[data-show]")) { SHOW = b.dataset.show; showHistory.last = ""; showHistory(""); }
  else if (b = at("[data-month]")) { MONTH = b.dataset.month; showHistory.last = ""; showHistory(""); $("#roll").scrollTop = 0; }
  else if (b = at("[data-event]")) b.setAttribute("aria-expanded", b.parentElement.classList.toggle("open"));
  else if (b = at("[data-day]")) {
    const day = b.dataset.day, n = +day.slice(8);
    if (SHOW !== "all") { SHOW = "all"; showHistory.last = ""; showHistory(""); }
    for (const x of $$(".hot")) x.classList.remove("hot");
    const title = $(`[data-is="${day}"]`), place = title || $$(".quiet").find(q => +q.dataset.toDay <= n && n <= +q.dataset.fromDay);
    place?.scrollIntoView({ behavior: calm() ? "auto" : "smooth", block: "center" });
    if (!title) toast(`Nothing happened on ${dayText(day)}.`);
    for (let x = title?.nextElementSibling; x?.classList.contains("ev"); x = x.nextElementSibling) x.classList.add("hot");
  }
});
