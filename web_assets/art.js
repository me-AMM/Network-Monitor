/* Every drawing on the page: the devices, the settings, the tiles and the eye. Only shapes, no data. */
"use strict";

const ART = {
  camera: `<path d="M42 94h34v-9H67V62H53v23H42z" fill="var(--b2)"/><path d="M16 24l72 13-7 34-71-13z" fill="var(--b)"/><path d="M13 20l80 14-2 10-80-14z" fill="var(--b2)"/><path d="M83 40l16 3-5 28-15-3z" fill="var(--b2)"/><circle cx="89" cy="56" r="8" fill="var(--scr)"/><circle cx="25" cy="47" r="4.5" fill="var(--scr)"/>`,
  printer: `<path d="M32 10h46v34H32z" fill="var(--l)" stroke="var(--b2)" stroke-width="4"/><path d="M41 21h28M41 31h18" stroke="var(--b)" stroke-width="4"/><rect x="10" y="38" width="90" height="42" rx="8" fill="var(--b)"/><path d="M10 60h90v12a8 8 0 0 1-8 8H18a8 8 0 0 1-8-8z" fill="var(--b2)"/><path d="M27 67h56l6 27H21z" fill="var(--l)" stroke="var(--b2)" stroke-width="4"/><circle cx="86" cy="49" r="4.5" fill="var(--scr)"/>`,
  router: `<path d="M25 56L16 10M85 56l9-46" stroke="var(--b2)" stroke-width="8" stroke-linecap="round"/><rect x="5" y="50" width="100" height="42" rx="10" fill="var(--b)"/><path d="M5 74h100v8a10 10 0 0 1-10 10H15A10 10 0 0 1 5 82z" fill="var(--b2)"/><g fill="var(--scr)"><circle cx="23" cy="62" r="5"/><circle cx="38" cy="62" r="5"/><circle cx="53" cy="62" r="5"/></g>`,
  wifi: `<path d="M20 34a50 50 0 0 1 70 0M36 49a27 27 0 0 1 38 0" fill="none" stroke="var(--b)" stroke-width="9" stroke-linecap="round"/><path d="M8 82q47-38 94 0v3a9 9 0 0 1-9 9H17a9 9 0 0 1-9-9z" fill="var(--b)"/><path d="M8 82h94v3a9 9 0 0 1-9 9H17a9 9 0 0 1-9-9z" fill="var(--b2)"/><circle cx="55" cy="73" r="5" fill="var(--scr)"/>`,
  server: `<rect x="23" y="5" width="64" height="89" rx="8" fill="var(--b)"/><g fill="var(--b2)"><rect x="31" y="14" width="48" height="17" rx="3"/><rect x="31" y="36" width="48" height="17" rx="3"/></g><path d="M34 65h42M34 74h42M34 83h42" stroke="var(--l)" stroke-width="4"/><g fill="var(--scr)"><circle cx="70" cy="22.500" r="4.500"/><circle cx="70" cy="44.500" r="4.500"/></g><path d="M37 22.500h16M37 44.500h16" stroke="var(--l)" stroke-width="4"/>`,
  pc: `<path d="M45 72h20l4 16H41z" fill="var(--b2)"/><rect x="30" y="86" width="50" height="8" rx="4" fill="var(--b2)"/><rect x="5" y="10" width="100" height="65" rx="8" fill="var(--b)"/><rect x="13" y="18" width="84" height="49" rx="3" fill="var(--b2)"/><path d="M23 30h30M23 42h20" stroke="var(--l)" stroke-width="5" stroke-linecap="round"/><path d="M23 55h50" stroke="var(--scr)" stroke-width="6" stroke-linecap="round"/>`,
  phone: `<rect x="31" y="6" width="48" height="88" rx="10" fill="var(--b)"/><rect x="37" y="16" width="36" height="61" rx="3" fill="var(--b2)"/><path d="M45 30h20M45 42h13" stroke="var(--l)" stroke-width="5" stroke-linecap="round"/><path d="M45 62h20" stroke="var(--scr)" stroke-width="6" stroke-linecap="round"/><circle cx="55" cy="85.500" r="4" fill="var(--l)"/>`,
  tv: `<path d="M37 78l-9 15M73 78l9 15" stroke="var(--b2)" stroke-width="7" stroke-linecap="round"/><rect x="1" y="12" width="108" height="68" rx="7" fill="var(--b)"/><rect x="8" y="19" width="94" height="54" rx="3" fill="var(--b2)"/><path d="M45 32l24 14-24 14z" fill="var(--scr)"/>`,
  other: `<rect x="14" y="14" width="82" height="74" rx="12" fill="var(--b)"/><path d="M14 66h82v10a12 12 0 0 1-12 12H26a12 12 0 0 1-12-12z" fill="var(--b2)"/><path d="M43 36q1-12 12-12t12 11q0 7-7 11-5 3-5 8" fill="none" stroke="var(--l)" stroke-width="7" stroke-linecap="round"/><circle cx="55" cy="67" r="4.500" fill="var(--scr)"/>`,
  mail: `<rect x="8" y="18" width="94" height="66" rx="8" fill="var(--b)"/><path d="M12 24l43 34 43-34" fill="none" stroke="var(--l)" stroke-width="7" stroke-linejoin="round"/>`,
  tele: `<path d="M6 48L102 10 84 88 52 66z" fill="var(--b)"/><path d="M52 66L102 10 38 58l2 28z" fill="var(--b2)"/><path d="M40 86l12-20 10 7z" fill="var(--scr)"/>`,
  beat: `<path d="M55 90C10 58 6 40 12 27 20 10 44 10 55 28 66 10 90 10 98 27c6 13 2 31-43 63z" fill="var(--b)"/><path d="M10 50h25l9-17 14 34 9-17h33" fill="none" stroke="var(--scr)" stroke-width="7" stroke-linejoin="round" stroke-linecap="round"/>`,
  pop: `<path d="M55 8c22 0 30 16 30 34 0 20 6 26 13 32H12c7-6 13-12 13-32C25 24 33 8 55 8z" fill="var(--b)"/><path d="M12 74h86v6H12z" fill="var(--b2)"/><circle cx="55" cy="87" r="9" fill="var(--scr)"/>`,
  find: `<path d="M68 64l30 28" stroke="var(--b2)" stroke-width="15" stroke-linecap="round"/><circle cx="46" cy="42" r="34" fill="var(--b)"/><circle cx="46" cy="42" r="23" fill="var(--l)"/><path d="M32 38a16 16 0 0 1 14-13" stroke="var(--scr)" stroke-width="6" fill="none" stroke-linecap="round"/>`,
  list: `<rect x="14" y="8" width="66" height="84" rx="8" fill="var(--b)"/><path d="M28 28h38M28 44h38M28 60h22" stroke="var(--l)" stroke-width="6" stroke-linecap="round"/><path d="M58 82l6-20 30-30 13 13-30 30z" fill="var(--b2)"/><path d="M94 32l13 13 5-6-12-13z" fill="var(--scr)"/>`,
  scan: `<circle cx="55" cy="50" r="42" fill="var(--b)"/><circle cx="55" cy="50" r="28" fill="none" stroke="var(--l)" stroke-width="5"/><circle cx="55" cy="50" r="9" fill="var(--scr)"/><path d="M55 2v20M55 78v20M7 50h20M83 50h20" stroke="var(--b2)" stroke-width="8" stroke-linecap="round"/>`,
  rules: `<path d="M55 6l42 14v26c0 26-18 40-42 48C31 86 13 72 13 46V20z" fill="var(--b)"/><path d="M55 6l42 14v26c0 26-18 40-42 48z" fill="var(--b2)"/><path d="M36 48l14 14 25-28" fill="none" stroke="var(--scr)" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>`,
  pass: `<circle cx="34" cy="50" r="28" fill="var(--b)"/><circle cx="29" cy="50" r="9" fill="var(--l)"/><path d="M60 43h44v14h-8v14H84V57H60z" fill="var(--b2)"/>`,
  codes: `<rect x="8" y="16" width="94" height="70" rx="8" fill="var(--b)"/><g fill="var(--l)"><rect x="20" y="29" width="30" height="10" rx="3"/><rect x="60" y="29" width="30" height="10" rx="3"/><rect x="20" y="46" width="30" height="10" rx="3"/><rect x="60" y="46" width="30" height="10" rx="3"/><rect x="60" y="63" width="30" height="10" rx="3"/></g><rect x="20" y="63" width="30" height="10" rx="3" fill="var(--scr)"/>`,
  page: `<path d="M31 46V32a24 24 0 0 1 48 0v14" fill="none" stroke="var(--b2)" stroke-width="11"/><rect x="17" y="42" width="76" height="52" rx="9" fill="var(--b)"/><circle cx="55" cy="63" r="8" fill="var(--scr)"/><path d="M55 66v15" stroke="var(--scr)" stroke-width="7" stroke-linecap="round"/>`,
  log: `<g fill="none" stroke-width="13"><rect x="8" y="33" width="42" height="34" rx="17" stroke="var(--b)"/><rect x="60" y="33" width="42" height="34" rx="17" stroke="var(--b)"/></g><path d="M38 50h34" stroke="var(--b2)" stroke-width="13" stroke-linecap="round"/><circle cx="55" cy="50" r="5" fill="var(--scr)"/>`,
  clock: `<circle cx="55" cy="50" r="42" fill="var(--b)"/><circle cx="55" cy="50" r="30" fill="var(--l)"/><path d="M55 30v21l14 9" fill="none" stroke="var(--b2)" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>`,
  gear: `<rect x="45" y="4" width="20" height="92" rx="5" fill="var(--b)" transform="rotate(0 55 50)"/><rect x="45" y="4" width="20" height="92" rx="5" fill="var(--b)" transform="rotate(45 55 50)"/><rect x="45" y="4" width="20" height="92" rx="5" fill="var(--b)" transform="rotate(90 55 50)"/><rect x="45" y="4" width="20" height="92" rx="5" fill="var(--b)" transform="rotate(135 55 50)"/><circle cx="55" cy="50" r="33" fill="var(--b)"/><circle cx="55" cy="50" r="14" fill="var(--l)"/>`,
  look: `<circle cx="55" cy="50" r="42" fill="var(--b)"/><path d="M55 8a42 42 0 0 1 0 84z" fill="var(--b2)"/><circle cx="38" cy="50" r="9" fill="var(--scr)"/><path d="M80 36a16 16 0 1 0 0 28 20 20 0 0 1 0-28z" fill="var(--l)"/>`,
};
document.querySelector("#defs").innerHTML = Object.entries(ART).map(([name, shapes]) =>
  `<symbol id="i-${name}" viewBox="0 0 110 100">${shapes}</symbol>`).join("") +
  `<pattern id="hx" width="112" height="198" patternUnits="userSpaceOnUse"><path d="M56 0V33L0 66V132L56 165V198M56 33L112 66V132L56 165" fill="none" stroke="var(--field)" stroke-width="5"/></pattern>
   <pattern id="hx2" width="56" height="99" patternUnits="userSpaceOnUse"><path d="M28 0V16.5L0 33V66L28 82.5V99M28 16.5L56 33V66L28 82.5" fill="none" stroke="var(--field)" stroke-width="2.5"/></pattern>`;

/* a honeycomb cell with radius r around (0, dy) */
const hex = (r, dy = 0) => `M0 ${dy - r}L${r * .866} ${dy - r / 2}V${dy + r / 2}L0 ${dy + r}L${-r * .866} ${dy + r / 2}V${dy - r / 2}Z`;
/* a tile: the dark edge below, the light face on top. alarm = something is wrong with the device on it */
const tile = (r, edge, alarm) => `<path d="${hex(r, edge)}" fill="var(${alarm ? "--pin" : "--side"})"/><path class="face" d="${hex(r)}" fill="var(--top)" ${alarm ? 'stroke="var(--pin)" stroke-width="4"' : ""}/>`;
/* the red mark with an exclamation sign */
const mark = (x, y, scale = 1) => `<g transform="translate(${x} ${y}) scale(${scale})"><circle r="12.5" fill="#fff"/><circle r="10.5" fill="var(--pin)"/><path d="M0-5.5V1.4M0 5.2v.4" stroke="#fff" stroke-width="3.2" stroke-linecap="round"/></g>`;
const drawing = (art, size, y, asleep) => `<g class="${asleep ? "sleep" : ""}"><use href="#i-${art}" x="${-size / 2}" y="${y}" width="${size}" height="${size * .91}"/></g>`;
/* one tile with its drawing, for the lists on the left side */
const small = (art, asleep) => `<svg viewBox="0 0 120 142" aria-hidden="true"><g transform="translate(60 66)">${tile(66, 12)}${drawing(art, 76, -35, asleep)}</g></svg>`;
/* a line from the eye to a group, with light running through it */
function cable(from, to, bend = 70) {
  const way = `M${from[0]} ${from[1]}Q${(from[0] + to[0]) / 2} ${(from[1] + to[1]) / 2 + bend} ${to[0]} ${to[1]}`;
  return `<path d="${way}" fill="none" stroke="var(--cable)" stroke-width="13" stroke-linecap="round"/><path class="flow" d="${way}" fill="none" stroke="var(--flow)" stroke-width="8" stroke-linecap="round" pathLength="100"/>`;
}

/* The eye: a radar beam turns in it, and the pupil looks at what needs somebody. id must be different for every eye on the page. */
const OUTER = "M-88 0Q0-96 88 0Q0 96-88 0Z", INNER = "M-68 0Q0-68 68 0Q0 68-68 0Z";
const eye = id => `<clipPath id="clip-${id}"><path d="${INNER}"/></clipPath><g class="eye"><path d="${OUTER}" fill="var(--e1)"/><path d="${INNER}" fill="var(--e3)"/>
  <g clip-path="url(#clip-${id})"><g class="sweep"><path d="M0 0L-38-66A76 76 0 0 1 0-76Z" fill="var(--e2)" opacity=".28"/><path d="M0 0L-18-74A76 76 0 0 1 0-76Z" fill="var(--e2)" opacity=".55"/><path d="M0 0V-76" stroke="var(--e2)" stroke-width="3"/><circle r="76" fill="none"/></g>
  <g fill="none" stroke="var(--e2)" stroke-width="2.5" opacity=".65"><circle r="32"/><circle r="52"/></g><g class="pupil" id="pupil-${id}"><circle r="17" fill="var(--e2)"/><circle r="8" fill="var(--ew)"/></g></g></g>`;
const eyeAt = (at, scale, id) => `<g transform="translate(${at})"><ellipse cy="${54 * scale + 6}" rx="${62 * scale}" ry="${12 * scale}" fill="var(--e3)" opacity=".22"/><g transform="scale(${scale})">${eye(id)}</g></g>`;
/* lets the pupil look from one point to another; without a target it looks straight ahead */
function lookAt(id, from, to) {
  const pupil = document.querySelector("#pupil-" + id);
  if (!pupil) return;
  const angle = to && Math.atan2(to[1] - from[1], to[0] - from[0]);
  pupil.style.transform = to ? `translate(${Math.cos(angle) * 25}px,${Math.sin(angle) * 15}px)` : "none";
}
/* the logo in the header, and on the pages around the app */
document.querySelectorAll("[data-eye]").forEach((place, i) => { place.innerHTML = `<svg class="${place.dataset.eye}" viewBox="-92 -66 184 132" aria-hidden="true">${eye("logo" + i)}</svg>`; });
