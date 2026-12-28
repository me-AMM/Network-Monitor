"""System tray icon (needs:  pip install pystray pillow - build.bat does this).

Menu: Open web page, Status window, Pause / Resume, Quit.
The icon is the eye of the web page on a berry hexagon, with an orange badge while there is an open incident.

pystray calls the menu functions from its own thread, so they only hand a command to the window
(on_command), and the window carries it out from its own thread.
As Windows services there is no window: see service_icon.py.
"""
import os, sys, threading

try:
    from PIL import Image, ImageDraw
    import pystray
except Exception:                      # not installed
    pystray = None

def available():
    return pystray is not None


def make_icon(alert=False, size=64):
    """The icon of the program in any size, with a red badge when alert is on. Up to 32 pixels it is a simpler drawing with thicker lines."""
    from PIL import Image, ImageDraw
    folder = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    with Image.open(os.path.join(folder, "web_assets", "logo_small.png" if size <= 32 else "logo.png")) as source:
        img = source.convert("RGBA")
    if alert:
        side = img.width
        d = ImageDraw.Draw(img)
        u = side / 512
        d.ellipse((350*u, 12*u, 500*u, 162*u), fill="#ffffff")
        d.ellipse((360*u, 22*u, 490*u, 152*u), fill="#fa644b")
        d.rounded_rectangle((416*u, 45*u, 434*u, 99*u), radius=9*u, fill="white")
        d.ellipse((416*u, 111*u, 434*u, 129*u), fill="white")
    return img.resize((size, size), Image.Resampling.LANCZOS)


TRAY_SIZE = 32          # Windows tray icon


def save_ico(path):
    """The program icon for Windows (.exe, shortcut, title bar): one file with every size Windows asks for,
    each made by make_icon()."""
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
            item("Open web page", lambda: self.on_command("web"), default=True),      # opens the window when the page is off
            item("Status window", lambda: self.on_command("open")),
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
            # the tray could not be shown: forget the icon, so the close button really closes
            # instead of hiding a window nobody can bring back
            if self.icon is icon:
                self.icon = None

    @property
    def running(self):
        return self.icon is not None

    def set_count(self, count):
        """Show the alert badge while count > 0 (open incidents)."""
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
