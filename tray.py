"""System tray icon (needs:  pip install pystray pillow - build.bat and install.sh do this).

Menu: Open window, Open web page, Pause / Resume, Quit.
The icon (an eye watching the network) is blue while there is no open incident and turns red while there is one.

pystray calls the menu functions from its own thread, so they only hand a command to the window
(on_command), and the window carries it out from its own thread.

Where it works:
  Windows          always.
  Linux            KDE, XFCE, Cinnamon and MATE show it. GNOME shows nothing unless the "AppIndicator" extension
                   is installed. A program started with sudo often cannot reach the desktop's tray, so the
                   icon may be missing there (see README: "run as your own user with setcap").
  macOS            not supported here (the tray must run on the main thread, which the window uses).
"""
import platform, threading

try:
    from PIL import Image, ImageDraw
    import pystray
except Exception:                      # not installed, or no display to attach to
    pystray = None

SYSTEM = platform.system()
NORMAL = (59, 130, 246)       # top of the blue tile  (#3B82F6)
ALERT = (239, 68, 68)         # top of the red tile   (#EF4444)


def available():
    return pystray is not None and SYSTEM in ("Windows", "Linux")


DARK_NORMAL = (29, 78, 216)   # bottom of the blue tile (#1D4ED8)
DARK_ALERT = (185, 28, 28)    # bottom of the red tile  (#B91C1C)
WHITE = (255, 255, 255, 255)
PULSE_RED = (220, 38, 38, 255)     # #DC2626: the heartbeat line on the white screen

# The logo is laid out on a 512 x 512 grid, exactly like logo/netmon_icon.svg in the program folder.
_EYE = (((24, 256), (120, 92), (392, 92), (488, 256)), ((488, 256), (392, 420), (120, 420), (24, 256)),
        ((64, 256), (150, 116), (362, 116), (448, 256)), ((448, 256), (362, 396), (150, 396), (64, 256)))
_SMALL_EYE = (((40, 256), (128, 104), (384, 104), (472, 256)), ((472, 256), (384, 408), (128, 408), (40, 256)),
              ((108, 256), (176, 156), (336, 156), (404, 256)), ((404, 256), (336, 356), (176, 356), (108, 256)))
_PULSE = ((210.4, 246), (236.8, 246), (245.2, 226.6), (257.2, 270.2), (269.2, 219.3), (278.8, 253.3),
          (283.6, 246), (301.6, 246))
_NODES = ((256, 176), (256, 336), (118, 250), (394, 250))
_LINKS = (((256, 206), (256, 188)), ((256, 312), (256, 324)), ((196, 250), (132, 250)), ((316, 250), (380, 250)))


def _curve(p0, p1, p2, p3, steps=40):
    pts = []
    for i in range(steps + 1):
        t = i / steps
        a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3
        pts.append((a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]))
    return pts


def make_icon(alert=False, size=64):
    """The program logo: an eye watching the network (a monitor with a heartbeat line, four linked devices),
    white on a rounded blue tile. Red tile with a "!" badge while there is an open incident (so it also shows
    without colour). At 32 px and smaller it draws only the eye and its pupil, which stays readable.
    The same drawing is in logo/netmon_icon*.svg in the program folder."""
    scale = 4                                           # draw big, then shrink, for smooth edges
    s = size * scale
    top, bottom = (ALERT, DARK_ALERT) if alert else (NORMAL, DARK_NORMAL)
    grad = Image.new("RGBA", (1, s))
    for y in range(s):
        t = y / (s - 1)
        grad.putpixel((0, y), tuple(round(a + (b - a) * t) for a, b in zip(top, bottom)) + (255,))
    grad = grad.resize((s, s))
    mask = Image.new("L", (s, s), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, s - 1, s - 1), radius=int(s * 116 / 512), fill=255)
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)
    small = size <= 32
    k = 1.0 if small else 0.86                          # the full drawing is shrunk a little inside the tile

    def P(x, y):                                        # 512-grid point -> pixels
        return ((256 + (x - 256) * k) * s / 512, (256 + (y - 256) * k) * s / 512)

    def W(w):                                           # 512-grid line width -> pixels
        return max(1, round(w * k * s / 512))

    def eye_ring(parts):
        ring = Image.new("L", (s, s), 0)
        rd = ImageDraw.Draw(ring)
        outer = [P(*p) for p in _curve(*parts[0]) + _curve(*parts[1])]
        inner = [P(*p) for p in _curve(*parts[2]) + _curve(*parts[3])]
        rd.polygon(outer, fill=255)
        rd.polygon(inner, fill=0)
        img.paste(Image.new("RGBA", (s, s), WHITE), (0, 0), ring)

    def circle(cx, cy, r, fill=None, outline=None, width=0):
        x0, y0 = P(cx - r, cy - r)
        x1, y1 = P(cx + r, cy + r)
        d.ellipse((x0, y0, x1, y1), fill=fill, outline=outline, width=width)

    if small:
        eye_ring(_SMALL_EYE)
        if alert:                                       # "!" instead of the pupil: clear without colour too
            d.rounded_rectangle((*P(240, 196), *P(272, 280)), radius=16 * s / 512, fill=WHITE)
            circle(256, 312, 18, fill=WHITE)
        else:
            circle(256, 256, 62, fill=WHITE)
    else:
        eye_ring(_EYE)
        circle(256, 256, 100, outline=WHITE, width=W(10))                      # the iris
        for a, b in _LINKS:
            d.line((P(*a), P(*b)), fill=WHITE, width=W(8))
        for cx, cy in _NODES:                                                  # the four devices
            circle(cx, cy, 12, outline=WHITE, width=W(8))
        x0, y0 = P(196, 206)
        x1, y1 = P(316, 286)
        d.rounded_rectangle((x0, y0, x1, y1), radius=12 * k * s / 512, fill=WHITE, outline=WHITE, width=W(10))
        d.line((P(256, 286), P(256, 308)), fill=WHITE, width=W(10))           # the monitor stand
        d.line((P(227, 310), P(285, 310)), fill=WHITE, width=W(10))
        d.line([P(*p) for p in _PULSE], fill=DARK_ALERT + (255,) if alert else PULSE_RED, width=W(7),
               joint="curve")                                                  # the heartbeat
        if alert:                                                              # the "!" badge (not shrunk)
            u = s / 512
            d.ellipse(((420 - 70) * u, (92 - 70) * u, (420 + 70) * u, (92 + 70) * u), fill=WHITE)
            d.ellipse(((420 - 58) * u, (92 - 58) * u, (420 + 58) * u, (92 + 58) * u), fill=DARK_ALERT + (255,))
            d.rounded_rectangle((411 * u, 54 * u, 429 * u, 104 * u), radius=9 * u, fill=WHITE)
            d.ellipse(((420 - 10) * u, (124 - 10) * u, (420 + 10) * u, (124 + 10) * u), fill=WHITE)
    return img.resize((size, size), Image.LANCZOS)


TRAY_SIZE = 32          # the simple eye drawing; Windows shrinks it to 16 or 24 px without losing detail


def save_icon(path, size=256):
    make_icon(False, size).save(path)


def save_ico(path):
    """The program icon for Windows (.exe, shortcut, title bar): one file with every size Windows asks for,
    each drawn at its own size (so 16 to 24 px get the simpler drawing)."""
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    frames = [make_icon(False, s) for s in sizes]
    frames[-1].save(path, format="ICO", sizes=[(s, s) for s in sizes], append_images=frames[:-1])


class Tray:
    def __init__(self, on_command, is_paused, web_running):
        """on_command(name) gets "open", "web", "pause" or "quit". is_paused() and web_running() say how to draw the menu."""
        self.on_command = on_command
        self.is_paused = is_paused
        self.web_running = web_running
        self.icon = None
        self.count = 0

    def _menu(self):
        item = pystray.MenuItem
        return pystray.Menu(
            item("Open window", lambda: self.on_command("open"), default=True),
            item("Open web page", lambda: self.on_command("web"), enabled=lambda _: bool(self.web_running())),
            item(lambda _: "Resume monitoring" if self.is_paused() else "Pause monitoring", lambda: self.on_command("pause")),
            pystray.Menu.SEPARATOR,
            item("Quit", lambda: self.on_command("quit")),
        )

    def _title(self):
        if self.count:
            return f"Network Monitor: {self.count} open incident{'s' if self.count != 1 else ''}"
        return "Network Monitor: no open incidents"

    def start(self):
        """Shows the icon. Returns False when this computer cannot show one."""
        if not available():
            return False
        try:
            self.icon = pystray.Icon("network_monitor", make_icon(False, TRAY_SIZE), self._title(), self._menu())
            # our own daemon thread (not run_detached), so the icon can never keep the program alive after the window closed
            threading.Thread(target=self._run, args=(self.icon,), daemon=True).start()
        except Exception:
            self.icon = None
            return False
        return True

    def _run(self, icon):
        try:
            icon.run()
        except Exception:
            # the desktop gave no tray (for example no D-Bus session for a program started as root):
            # forget the icon, so the close button really closes instead of hiding a window nobody can bring back
            if self.icon is icon:
                self.icon = None

    @property
    def running(self):
        return self.icon is not None

    def set_count(self, count):
        """Red icon while count > 0 (open incidents)."""
        was, self.count = self.count, count
        if self.icon is None or (count == was and self.icon.title == self._title()):
            return
        try:
            if bool(count) != bool(was):
                self.icon.icon = make_icon(bool(count), TRAY_SIZE)
            self.icon.title = self._title()
        except Exception:
            pass

    def refresh_menu(self):
        if self.icon is not None:
            try:
                self.icon.update_menu()
            except Exception:
                pass

    def notify(self, text):
        if self.icon is not None:
            try:
                self.icon.notify(text[:250], "Network Monitor")
            except Exception:                           # not every desktop supports these messages
                pass

    def stop(self):
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass
            self.icon = None
