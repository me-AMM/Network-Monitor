"""The colors of the web page ("Berry and mint"), once for light and once for dark. Everything else about the look is in
web_assets/style.css, which only uses the names below, for example var(--bg).

The page is dark when Windows is dark. Somebody who chooses light or dark in Settings gets that (web_assets/look.js)."""

LIGHT = {"bg": "#b9e0cf", "field": "#a9d6c2", "panel": "#fbfefc", "ink": "#2f0e27", "mu": "#6b5366", "line": "#d6e9e0",      # page and text
         "pur": "#7d2463", "on": "#ffffff",                                                                          # buttons and their text
         "bad": "#bd2f1c", "pin": "#d3341f", "wait": "#8a5800", "good": "#1d6b50",                                    # what needs somebody
         "b": "#8f2d72", "b2": "#531440", "l": "#fbe4f3", "scr": "#ffc94d",                                           # the drawings
         "top": "#fbfffd", "side": "#6fb99c", "cable": "#4f9f81", "flow": "#ffffff",                                  # tiles and lines
         "e1": "#5e1849", "e2": "#2f9b78", "e3": "#2f0e27", "ew": "#ffffff"}                                          # the eye
DARK = {"bg": "#1f0b1a", "field": "#2d1226", "panel": "#2b1125", "ink": "#fbeef7", "mu": "#ccaec3", "line": "#4a2440",
        "pur": "#8ee0c0", "on": "#1f0b1a",
        "bad": "#ff9180", "pin": "#ff6f5a", "wait": "#efb551", "good": "#8ee0c0",
        "b": "#a5ecd0", "b2": "#2a7a60", "l": "#ffffff", "scr": "#ffc94d",
        "top": "#4a1c3e", "side": "#2c0f25", "cable": "#4f9f81", "flow": "#8ee0c0",
        "e1": "#6fcaa8", "e2": "#2f9b78", "e3": "#1f0b1a", "ew": "#fbfffd"}


def _names(colors, scheme):
    return "{color-scheme:" + scheme + ";" + "".join(f"--{name}:{color};" for name, color in colors.items()) + "}"


CSS = (":root" + _names(LIGHT, "light")
       + "\n@media(prefers-color-scheme:dark){:root:not([data-theme=light])" + _names(DARK, "dark") + "}"
       + "\n:root[data-theme=dark]" + _names(DARK, "dark") + "\n")
