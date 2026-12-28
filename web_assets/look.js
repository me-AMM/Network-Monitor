/* Runs before the page is drawn: light or dark, when somebody chose it. Without a choice the page follows Windows. */
"use strict";
function look(choice) {
  if (choice === "light" || choice === "dark") document.documentElement.dataset.theme = choice;
  else delete document.documentElement.dataset.theme;
}
try { look(localStorage.getItem("look")); } catch { /* private window: no choice is kept */ }
