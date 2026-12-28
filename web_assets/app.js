/* The core of the app: it asks the server for data, decides which page is shown, and fills the left side.
   The address says where you are, so the Back button of the browser works:
     #/   #/group/camera   #/device/cam 1   #/history   #/settings   #/settings/mail
   Text from the network (device names, scan results) always goes through esc(), so it can never become part of the page's code. */
"use strict";

const $ = q => document.querySelector(q), $$ = q => [...document.querySelectorAll(q)];
const ADMIN = document.body.dataset.role === "admin", MAX = +document.body.dataset.max;
const PAGES = {};                       // name -> {show(rest, dir), ...}; net.js, history.js and settings.js add theirs
const esc = text => String(text ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
const count = n => WORDS[n] ?? n;
const onPhone = () => innerWidth < 820;
const calm = () => matchMedia("(prefers-reduced-motion:reduce)").matches;
const button = "tabindex=\"0\" role=\"button\"";              // for a shape inside a picture

/* ---- times. The server writes "2026-12-28 14:31:00", in the time of the monitoring PC */
let NOW = "";
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const dayOf = time => time.slice(0, 10), clockOf = time => time.slice(11, 16);
const dayText = day => `${+day.slice(8, 10)} ${MONTHS[+day.slice(5, 7) - 1]}`;
const since = time => dayOf(time) === dayOf(NOW) ? clockOf(time) : `${dayText(time)}, ${clockOf(time)}`;

/* ---- talking to the server */
let touched = false;                    // a click or a key since the last request: only then the admin session stays alive
for (const kind of ["pointerdown", "keydown"]) addEventListener(kind, () => { touched = true; }, true);

async function answer(request) {
  const reply = await request, body = await reply.json().catch(() => ({ error: "The answer could not be read. Reload the page." }));
  if (body.login) { location.href = body.login; return new Promise(() => {}); }       // signed out: leave, and answer nobody
  if (!reply.ok) throw Object.assign(new Error(body.error || "That did not work."), { status: reply.status });
  return body;
}

/* byItself = the page refreshes itself; without a click since the last time this does not count as activity */
function get(path, args = {}, byItself = false) {
  const query = new URLSearchParams(args);
  if (byItself && !touched) query.set("auto", "1");
  touched = false;
  return answer(fetch(`${path}?${query}`));
}

/* form = {name: value} or FormData */
function send(path, form = {}) {
  let data = form;
  if (!(form instanceof FormData)) {
    data = new FormData();
    for (const [name, value] of Object.entries(form)) data.append(name, value);
  }
  data.set("csrf", document.body.dataset.csrf);
  touched = false;
  return answer(fetch(path, { method: "POST", body: data }));
}

/* A button that does something: it waits, says what happened, and shows an error where the button is.
   then = what to do after it worked. */
async function press(where, path, form, then) {
  const box = where.closest(".act") || where.parentElement, old = where.textContent;
  let error = box.querySelector(".err");
  if (!error) { error = document.createElement("p"); error.className = "err"; error.setAttribute("role", "alert"); box.append(error); }
  error.textContent = "";
  where.disabled = true;
  where.classList.add("working");
  try {
    const done = await send(path, form);
    if (done.note) toast(done.note);
    if (then) await then(done);
  } catch (e) {
    error.textContent = e.message;
    error.scrollIntoView({ block: "nearest" });
  } finally {
    where.disabled = false;
    where.classList.remove("working");
    if (where.textContent !== old) where.textContent = old;
  }
}

function toast(text) {
  const box = $("#toast");
  box.textContent = text;
  box.classList.add("on");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => box.classList.remove("on"), 2500 + text.length * 45);
}

/* ---- the left side. dir = "fwd" or "bck" when somebody goes somewhere, "" when only the content is new */
function side(html, where, dir = "") {
  const say = $("#say"), active = document.activeElement;
  if (!dir && side.last !== "") {       // side.last = "" means: draw it in any case
    if (side.last === html) return;
    if (say.contains(active) && active.matches("input,select,textarea") || say.querySelector("input:checked")) return;   // somebody is filling it in
  }
  const open = dir ? [] : [...say.querySelectorAll("details[open]")].map(d => d.dataset.key), focus = !dir && say.contains(active) ? active.dataset.focus : "";
  side.last = html;
  $("#where").innerHTML = where;
  say.innerHTML = html;
  for (const key of open) say.querySelector(`details[data-key="${key}"]`)?.setAttribute("open", "");
  if (focus) say.querySelector(`[data-focus="${focus}"]`)?.focus({ preventScroll: true });
  if (!dir) return;
  say.className = "";
  void say.offsetWidth;                 // starts the animation again
  say.className = dir;
  if (onPhone()) scrollTo(0, 0); else $("#tell").scrollTop = 0;
}
const crumbs = (...steps) => steps.map((s, i) => Array.isArray(s) ? `<a href="${s[0]}">${esc(s[1])}</a>` : `<span${i ? "" : ' class="here"'}>${esc(s)}</span>`).join("<span>/</span>");
const more = (key, title, html) => `<details data-key="${key}"><summary>${title}</summary>${html}</details>`;

/* ---- where we are */
const to = (...parts) => "#/" + parts.map(encodeURIComponent).join("/");
let AT = { page: "", rest: [] };
function parts() {
  try { return location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent); } catch { return []; }
}
function route() {
  let [first, ...rest] = parts();
  const page = ADMIN && (first === "history" || first === "settings") ? first : "net";
  if (page === "net") rest = first ? [first, ...rest] : [];
  const deeper = page !== AT.page || rest.length >= AT.rest.length;
  AT = { page, rest };
  document.body.dataset.page = page;
  document.body.classList.remove("quietly");
  for (const tab of $$("[data-tab]")) {
    tab.classList.toggle("on", tab.dataset.tab === page);
    if (tab.dataset.tab === page) tab.setAttribute("aria-current", "page"); else tab.removeAttribute("aria-current");
  }
  if ($("#find").value) { $("#find").value = ""; PAGES.net.search?.(); }
  PAGES[page].show(rest, deeper ? "fwd" : "bck");
}
addEventListener("hashchange", route);

/* A click on anything with data-to goes there; pictures are not links, so they need this. Enter and Space work like a click. */
document.addEventListener("click", e => {
  const target = e.target.closest("[data-to]");
  if (target) location.hash = target.dataset.to;
});
document.addEventListener("keydown", e => {
  if ((e.key === "Enter" || e.key === " ") && e.target.closest("svg [role=button]")) {
    e.preventDefault();
    e.target.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  }
  if (e.key === "Escape") {
    if ($("#find").value) { $("#find").value = ""; PAGES.net.search(); return; }
    const up = parts().slice(0, -1);
    if (parts().length) location.hash = PAGES[AT.page].up?.() ?? to(...up);
  }
});

/* ---- the live data. NET = the last answer of /api/net */
let NET = null, refreshTimer;
async function refresh(byItself = true) {
  clearTimeout(refreshTimer);
  let wait = 10000;
  try {
    if (!document.hidden || !byItself) {
      NET = await get("/api/net", {}, byItself);
      NOW = NET.now;
      $("#stale").hidden = true;
      if (!refresh.started) { refresh.started = true; PAGES.net.fresh(); route(); }
      else PAGES.net.fresh();
      if (PAGES.net.waiting?.()) wait = 2000;
    }
  } catch (e) {                         // old data must never look like new data
    const box = $("#stale");
    box.hidden = false;
    box.textContent = `${e.status ? e.message : "The web page cannot be reached."} ${NOW ? `What you see is from ${clockOf(NOW)}.` : ""} I keep trying.`;
  }
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refresh, wait);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
document.addEventListener("DOMContentLoaded", () => refresh());
