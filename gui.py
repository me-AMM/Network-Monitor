"""The small window of the Network Monitor (customtkinter). Start it with app.py.

Everything you do with the program happens on the web page. This window has only what the web page cannot do itself:
    the first-time setup   the admin password and the permission to scan
    a short status         is it running, at which address, with which certificate
    another web port       when the page cannot start because its port is taken
    a new admin sign-in    after a forgotten password or a lost phone
The close button hides the window next to the clock (tray.py) and the monitoring goes on.
"""
import queue
import tkinter as tk

import customtkinter as ctk
import engine_api, monitor, settings, shared, tray, users, web
from service import CONSENT_TEXT, open_path, plural

FONT = "Segoe UI"
# (light mode, dark mode)
BG, CARD = ("#F4F1FA", "#171323"), ("#FFFFFF", "#231E32")
TEXT, MUTED = ("#1F1833", "#F4EFFB"), ("#635B75", "#BCB3CE")
ACCENT, ACCENT_HOVER = ("#50328E", "#604497"), ("#412776", "#7152AE")
RED, GREEN = ("#B91C1C", "#F87171"), ("#15803D", "#4ADE80")


def font(size, weight="normal"):
    return ctk.CTkFont(family=FONT, size=size, weight=weight)


class App(ctk.CTk):
    def __init__(self, svc, start_hidden=False):
        ctk.set_appearance_mode("system")
        super().__init__(fg_color=BG)
        self.svc = svc
        self.commands = queue.Queue()           # from the tray icon's own thread
        self.told_tray = False
        self.resetting = False                  # a new admin sign-in was asked for
        self.drawn = None                       # which view is on screen: "setup" or "status"
        self.title("Network Monitor")
        self.geometry("560x600")
        self.minsize(480, 520)
        self._icon()
        self.after(260, self._icon)             # customtkinter puts its own icon there after 200 ms
        ctk.CTkLabel(self, text="Network Monitor", font=font(24, "bold"), text_color=TEXT).pack(anchor="w", padx=28, pady=(24, 10))
        self.view = ctk.CTkFrame(self, fg_color="transparent")
        self.view.pack(fill="both", expand=True, padx=28, pady=(0, 24))

        svc.listeners.append(self._on_service)
        svc.start()
        self.tray = tray.Tray(self.commands.put, lambda: svc.paused, lambda: bool(shared.WEB["port"]))
        self.tray.start()
        self.protocol("WM_DELETE_WINDOW", self._close_button)
        self.refresh()
        self.after(120, self._poll)
        self.after(1000, self._every_second)
        if start_hidden and self.tray.running:
            self.withdraw()

    def _icon(self):
        try:
            self.iconbitmap(monitor.resource("netmon.ico"))
        except tk.TclError:                     # no icon is never a reason to stop
            pass

    # ---- small helpers
    def _label(self, text="", size=13, color=TEXT, weight="normal", gap=(0, 8)):
        label = ctk.CTkLabel(self.view, text=text, font=font(size, weight), text_color=color, anchor="w", justify="left", wraplength=480)
        label.pack(fill="x", pady=gap)
        return label

    def _button(self, master, text, command, main=False):
        look = {"fg_color": ACCENT, "text_color": "#FFFFFF"} if main else {"fg_color": CARD, "text_color": TEXT}
        return ctk.CTkButton(master, text=text, command=command, height=40, corner_radius=8, hover_color=ACCENT_HOVER if main else BG,
                             font=font(14, "bold" if main else "normal"), **look)

    # ---- the two views
    def refresh(self):
        """Draws the view that fits now and fills in the newest values."""
        view = "status" if users.has_admin() and not self.resetting else "setup"
        if view != self.drawn:
            self.drawn = view
            for child in self.view.winfo_children():
                child.destroy()
            self._draw_setup() if view == "setup" else self._draw_status()
        if view == "status":
            self._fill_status()

    def _draw_setup(self):
        self._label("Reset the admin sign-in" if self.resetting else "First-time setup", 18, weight="bold", gap=(0, 4))
        if self.resetting:
            self._label("The old password and the old authenticator app stop working. The web page then connects a new app.", color=RED)
        self._label(f"Choose the password of the user \"admin\" for the web page. At least {users.MIN_PASSWORD} characters.", color=MUTED)
        self.pw, self.pw2 = (ctk.CTkEntry(self.view, show="•", height=38, placeholder_text=text) for text in ("Password", "Repeat the password"))
        self.pw.pack(fill="x", pady=(0, 8))
        self.pw2.pack(fill="x", pady=(0, 16))
        self._label(CONSENT_TEXT, color=MUTED)
        self.agree = ctk.CTkCheckBox(self.view, text="I own these devices or have permission. Allow scanning.", font=font(13),
                                     text_color=TEXT, fg_color=ACCENT, hover_color=ACCENT_HOVER)
        if self.svc.has_consent():
            self.agree.select()
        self.agree.pack(anchor="w", pady=(0, 4))
        self._label("You can also allow this later on the web page.", 12, MUTED)
        self.error = self._label(color=RED)
        self._button(self.view, "Save and open the web page", self.finish_setup, main=True).pack(fill="x")
        if self.resetting:
            self._button(self.view, "Cancel", lambda: self.show_reset(False)).pack(fill="x", pady=(10, 0))

    def show_reset(self, on=True):
        self.resetting = on
        self.refresh()

    def finish_setup(self):
        if self.pw.get() != self.pw2.get():
            self.error.configure(text="The two passwords do not match.")
            return
        try:
            (engine_api.API.reset_admin if self.resetting else engine_api.API.first_admin)(self.pw.get(), None, "desktop")
        except (engine_api.Problem, OSError) as e:
            self.error.configure(text=str(e))
            return
        if self.agree.get() and not self.svc.has_consent():
            self.svc.give_consent()
        self.resetting = False
        self.refresh()
        self.open_web()

    def _draw_status(self):
        self.state_label = self._label(size=18, weight="bold", gap=(0, 4))
        self.counts = self._label(color=MUTED, gap=(0, 16))
        self.address = self._label(gap=(0, 4))
        self.certificate = self._label(size=11, color=MUTED, gap=(0, 12))
        self.port_row = ctk.CTkFrame(self.view, fg_color="transparent")
        self.port = ctk.CTkEntry(self.port_row, width=110, height=38)
        self.port.insert(0, str(self.svc.cfg["web_port"]))
        self.port.pack(side="left", padx=(0, 10))
        self._button(self.port_row, "Use this port", self.change_port).pack(side="left")
        self.web_button = self._button(self.view, "Open the web page", self.open_web, main=True)
        self.web_button.pack(fill="x", pady=(4, 10))
        self.pause_button = self._button(self.view, "Pause", self.toggle_pause)
        self.pause_button.pack(fill="x", pady=(0, 10))
        self._button(self.view, "Reset the admin sign-in", self.show_reset).pack(fill="x", pady=(0, 10))
        self._button(self.view, "Quit (stops the monitoring)", self.quit_app).pack(fill="x", pady=(0, 14))
        self.message = self._label(color=MUTED)

    def _fill_status(self):
        svc, port = self.svc, shared.WEB["port"]
        self.state_label.configure(text="Paused. Nothing is checked." if svc.paused else "Monitoring is running",
                                   text_color=RED if svc.paused else GREEN)
        down = sum(s["status"] == "no_response" for s in svc.snaps.values())
        self.counts.configure(text=f"{plural(len(svc.devices), 'device')}, {down} not answering, "
                                   f"{plural(sum(map(len, svc.open_map.values())), 'open incident')}."
                                   + (f" Last check: {svc.last_round}" if svc.last_round else ""))
        self.address.configure(text=f"Web page: {svc.web_url}" if port else f"The web page is off. {shared.WEB['error']}",
                               text_color=TEXT if port else RED)
        shown = port and shared.WEB["scheme"] == "https"
        self.certificate.configure(text=f"Certificate, to compare with the browser (SHA-256): {web.certificate_fingerprint()}" if shown else "")
        self.web_button.configure(state="normal" if port else "disabled")
        self.pause_button.configure(text="Resume" if svc.paused else "Pause")
        if port:
            self.port_row.pack_forget()
        elif not self.port_row.winfo_manager():
            self.port_row.pack(before=self.web_button, anchor="w", pady=(0, 12))
        news = svc.recent_messages()
        self.message.configure(text=news[0]["text"] if news else "", text_color=RED if news and news[0]["error"] else MUTED)

    def change_port(self):
        text = self.port.get().strip()
        cfg = dict(self.svc.cfg, web_port=int(text) if text.isascii() and text.isdigit() else 0)
        problem = settings.port_problem(cfg)
        if not problem:
            try:
                self.svc.save_settings(cfg)
                problem = "The web page starts again in a few seconds."
            except OSError as e:
                problem = f"Not saved. {e}"
        self.address.configure(text=problem)

    # ---- what happens in the service and in the tray
    def _poll(self):
        self.svc.pump()
        try:
            while True:
                {"open": self.show_window, "web": self.open_web, "pause": self.toggle_pause,
                 "quit": self.quit_app}[self.commands.get_nowait()]()
        except queue.Empty:
            pass
        if not self.svc.stopping.is_set():
            self.after(120, self._poll)

    def _on_service(self, kind, *data):
        if kind == "incidents":
            self.tray.set_count(sum(map(len, self.svc.open_map.values())))
        if kind == "new":
            opened = [r for event, r in data[0] if event == "opened"]
            if opened and self.svc.cfg["tray_popups"]:
                more = f" (and {len(opened) - 1} more)" if len(opened) > 1 else ""
                self.tray.notify(f"{opened[0]['device_name']}: {opened[0]['incident_type']}{more}")

    def _every_second(self):
        if self.state() != "withdrawn":
            self.refresh()
        self.after(1000, self._every_second)

    def open_web(self):
        if shared.WEB["port"]:
            open_path(shared.web_url("localhost"))
        else:
            self.show_window()

    def toggle_pause(self):
        self.svc.set_paused(not self.svc.paused)
        self.tray.refresh_menu()
        self.refresh()

    def show_window(self):
        self.deiconify()
        self.lift()
        self.refresh()

    def _close_button(self):
        if not self.tray.running:               # nobody could bring a hidden window back
            self.quit_app()
            return
        self.withdraw()
        if not self.told_tray:
            self.told_tray = True
            self.tray.notify("Still monitoring. Use this icon to open the web page or to quit.")

    def quit_app(self):
        self.tray.stop()
        self.svc.stop()
        self.destroy()
