"""The icon next to the clock when Network Monitor runs as Windows services.

Windows never lets a service show anything on the screen. So this is a small program of its own:  NetworkMonitor.exe --icon
The setup starts it at every sign-in. It runs as the person who is signed in, without Administrator rights. It cannot read the
private data, so it shows only whether the monitoring runs, not the incidents. Stopping or starting the services needs
Administrator rights: Windows asks for them each time.

This file must not import any part of the engine (test_service_icon.py checks that)."""
import ctypes, os, re, subprocess, sys, threading

import pywintypes, win32api, win32event, win32service, win32serviceutil

import data_dir, tray

ENGINE, WEB = "NetworkMonitor", data_dir.WEB_SERVICE         # the same names as in installer.iss
RUNNING, STOPPED = win32service.SERVICE_RUNNING, win32service.SERVICE_STOPPED
EVERY = 3                           # seconds between two looks at the services


def state(name):
    """What Windows says about a service, or None when it is not installed."""
    try:
        return win32serviceutil.QueryServiceStatus(name)[1]
    except Exception:
        return None


def web_address():
    """Where the web page is. The engine writes it down (service.py). Never anything but a page on this PC."""
    try:
        with open(data_dir.ADDRESS_FILE, encoding="ascii") as f:
            text = f.read(100).strip()
    except (OSError, ValueError):
        text = ""
    return text if re.fullmatch(r"https?://localhost:\d{4,5}", text) else "https://localhost:1717"


def open_page():
    try:
        os.startfile(web_address())
    except OSError:
        message(f"The web page could not be opened. Type this into your browser: {web_address()}")


def message(text):
    ctypes.windll.user32.MessageBoxW(None, text, "Network Monitor", 0x40)


def ask_admin(command):
    """Starts this program again with Administrator rights, to stop or start the services. Windows asks the person."""
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, f"--services {command}", None, 0)


def control(command):
    """Runs with Administrator rights. The web page needs the engine: it stops first and starts last."""
    try:
        for name in (WEB, ENGINE) if command == "stop" else (ENGINE, WEB):
            wanted = STOPPED if command == "stop" else RUNNING
            if state(name) != wanted:
                (win32serviceutil.StopService if command == "stop" else win32serviceutil.StartService)(name)
                win32serviceutil.WaitForServiceStatus(name, wanted, 40)
        return 0
    except Exception as e:
        message(f"Windows could not {command} the monitoring. Look at the two Network Monitor services in services.msc.\n\n{e}")
        return 1


class ServiceIcon:
    def __init__(self):
        self.icon = None
        self.engine = self.web = None
        self.closing = threading.Event()

    def _menu(self):
        item = tray.pystray.MenuItem
        return tray.pystray.Menu(
            item(lambda _: self._title(), None, enabled=False),
            tray.pystray.Menu.SEPARATOR,
            item("Open web page", lambda: open_page(), default=True),
            item("Stop monitoring", lambda: ask_admin("stop"), visible=lambda _: self._fine()),
            item("Start monitoring", lambda: ask_admin("start"), visible=lambda _: not self._fine()),
            tray.pystray.Menu.SEPARATOR,
            item("Hide this icon (monitoring goes on)", lambda: self.close()),
        )

    def _fine(self):
        return self.engine == RUNNING and self.web == RUNNING

    def _title(self):
        if self.engine != RUNNING:
            return "Network Monitor is NOT monitoring"
        return "Network Monitor: Monitoring is on" + ("" if self.web == RUNNING else ", but the web page is off")

    def look(self):
        """Asks Windows about the services and changes the icon when something changed."""
        before, was_on = (self.engine, self.web), self.engine == RUNNING
        self.engine, self.web = state(ENGINE), state(WEB)
        if (self.engine, self.web) == before:
            return
        self.icon.icon = tray.make_icon(not self._fine(), tray.TRAY_SIZE)
        self.icon.title = self._title()
        self.icon.update_menu()
        if was_on and self.engine != RUNNING:
            self.icon.notify("The monitoring stopped. Right-click this icon to start it.", "Network Monitor")

    def _watch(self, icon):
        icon.visible = True
        while not self.closing.is_set():
            try:
                self.look()
            except Exception:                           # for example Explorer restarts: try again
                pass
            self.closing.wait(EVERY)

    def close(self):
        self.closing.set()
        self.icon.stop()

    def run(self):
        self.engine, self.web = state(ENGINE), state(WEB)
        self.icon = tray.pystray.Icon("network_monitor_service", tray.make_icon(not self._fine(), tray.TRAY_SIZE), self._title(), self._menu())
        self.icon.run(setup=self._watch)


def main():
    """Called for --icon. One icon for each person who is signed in."""
    if sys.stderr is None:                              # the program has no console: give libraries a place to write to
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    try:
        only_one = win32event.CreateMutex(None, False, "Local\\NetworkMonitorIcon")
    except pywintypes.error:                            # an icon with Administrator rights is there already
        return 0
    if win32api.GetLastError() == 183 or not tray.available():       # 183: it exists already
        return 0
    ServiceIcon().run()
    del only_one
    return 0


def show():
    """For the shortcut: the web page, and the icon if somebody hid it."""
    open_page()
    subprocess.Popen([sys.executable, "--icon"], close_fds=True, env=dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1"))
