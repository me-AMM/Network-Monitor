"""The desktop window of the Network Monitor (customtkinter).

Start it with app.py. The monitoring itself is in service.py, so it keeps running when the window is hidden
in the tray. The heavy lists (devices, incidents, scan findings) are drawn as tables and text blocks instead of
one widget per item, and they are only redrawn when their data changed, so the window stays smooth with 50 devices.
"""
import hashlib, ipaddress, os, queue, threading, time
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
import tkinter as tk

import customtkinter as ctk
import devices_io, discovery, events, local_mail, mailer, monitor, rules, scanflow, scanner, scheduler, settings, shared, tray
from service import CONSENT_TEXT, mail_web, open_path

MAX_DEVICES = shared.MAX_DEVICES    # 50
NAME_RE = shared.NAME_RE
QUICK, DEEP, UDP = scanner.QUICK, scanner.DEEP, scanner.UDP
VIEWS = {"Quick scan": QUICK, "Deep scan": DEEP, "UDP scan": UDP}
TOP_FINDINGS = 8                    # findings shown per device before "Show all"
TICK, NO_TICK = "☑", "☐"  # ballot box with / without check

FONT = "Segoe UI"

# ---------------------------------------------------------------- look
# (light mode, dark mode)
BG = ("#F2F4F8", "#0F1319")
SURFACE = ("#FFFFFF", "#171C24")
SURFACE_2 = ("#EEF1F6", "#1E2530")
BORDER = ("#E1E5ED", "#28303C")
TEXT = ("#0F172A", "#E7EBF2")
MUTED = ("#64748B", "#8C97A9")
ACCENT = ("#2457D6", "#3B82F6")
ACCENT_HOVER = ("#1C47B5", "#2D6FE0")
ACCENT_SOFT = ("#DCE7FD", "#22365C")
RED_TEXT = ("#B91C1C", "#F87171")
AMBER = ("#B45309", "#FBBF24")
GREEN_TEXT = ("#15803D", "#4ADE80")

STATUS = {
    "reachable":   dict(label="Reachable",       dot=("#16A34A", "#22C55E"), fg=GREEN_TEXT, bg=("#DCFCE7", "#13301F")),
    "no_response": dict(label="No response",     dot=("#DC2626", "#EF4444"), fg=RED_TEXT,   bg=("#FEE2E2", "#3A1719")),
    "not_checked": dict(label="Not yet checked", dot=("#94A3B8", "#64748B"), fg=("#475569", "#9AA6B8"), bg=("#EAEEF4", "#232B37")),
}
RISK_COLOR = {"High": RED_TEXT, "Medium": AMBER, "Low": GREEN_TEXT, "Unverified": MUTED,
              "None found": GREEN_TEXT, "Scan failed": MUTED}
RISK_ORDER = {"High": 0, "Medium": 1, "Unverified": 2, "Low": 3, "None found": 4, "Scan failed": 5}


def font(size, weight="normal"):
    return ctk.CTkFont(family=FONT, size=size, weight=weight)


def dark():
    return ctk.get_appearance_mode() == "Dark"


def col(pair):
    return pair[1] if dark() else pair[0]


def hhmmss(ts):
    return ts.split(" ")[1] if ts and " " in ts else (ts or "")


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def set_window_icon(win):
    """The program icon (netmon.ico) in the title bar and the taskbar."""
    try:
        win.iconbitmap(monitor.resource("netmon.ico"))
    except Exception:                       # no icon is never a reason to stop
        pass


def icon_later(win):
    """customtkinter puts its own icon on new windows after 200 ms; put ours back after that."""
    set_window_icon(win)
    win.after(260, lambda: set_window_icon(win) if win.winfo_exists() else None)


def place_dialog(win, master, w, h, third=3):
    """Centres a dialog on the window, made smaller when the screen (or its scaling) leaves less room."""
    scale = getattr(master, "scale", 1.0) or 1.0
    room_w, room_h = master.winfo_width() / scale, master.winfo_height() / scale     # the main window's own size
    if room_h > 300:
        w, h = min(w, int(room_w) - 20), min(h, int(room_h) - 20)
    x = master.winfo_rootx() + (master.winfo_width() - w) // 2
    y = master.winfo_rooty() + (master.winfo_height() - h) // third
    win.geometry(f"{w}x{h}+{max(x, 0)}+{max(y, 0)}")


def secondary(master, text, width, command):
    return ctk.CTkButton(master, text=text, width=width, height=38, corner_radius=8, fg_color="transparent",
                         border_width=1, border_color=BORDER, text_color=TEXT, hover_color=SURFACE_2,
                         font=font(13), command=command)


def primary(master, text, width, command, state="normal"):
    return ctk.CTkButton(master, text=text, width=width, height=38, corner_radius=8, fg_color=ACCENT,
                         hover_color=ACCENT_HOVER, text_color="#FFFFFF", font=font(13, "bold"),
                         command=command, state=state)


def table(master, columns, heads, height=None, select="browse"):
    """A themed ttk.Treeview with a scrollbar inside a rounded card. Returns (card, tree)."""
    card = ctk.CTkFrame(master, corner_radius=14, fg_color=SURFACE, border_width=1, border_color=BORDER)
    card.grid_columnconfigure(0, weight=1)
    card.grid_rowconfigure(0, weight=1)
    tree = ttk.Treeview(card, columns=columns, show="headings", style="Mon.Treeview", selectmode=select,
                        height=height or 3)      # small request: the window's grid weights share out the space
    for key in columns:
        text, width, stretch = heads[key]
        tree.heading(key, text=text, anchor="w")
        tree.column(key, width=width, minwidth=min(width, 40), anchor="w", stretch=stretch)
    tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
    scroll = ctk.CTkScrollbar(card, command=tree.yview, corner_radius=6)
    scroll.grid(row=0, column=1, sticky="ns", padx=(2, 6), pady=8)
    tree.configure(yscrollcommand=scroll.set)
    return card, tree


def popup_menu(master, button, items):
    """items = [(label, command or None)]; None as the item makes a separator, a None command a grey line."""
    m = tk.Menu(master, tearoff=0, font=(FONT, 10), bg=col(SURFACE), fg=col(TEXT), activebackground=col(ACCENT),
                activeforeground="#FFFFFF", disabledforeground=col(MUTED), bd=0, relief="flat")
    for item in items:
        if item is None:
            m.add_separator()
        else:
            label, cmd = item
            m.add_command(label=label, command=cmd or (lambda: None), state="normal" if cmd else "disabled")
    try:
        m.tk_popup(button.winfo_rootx(), button.winfo_rooty() + button.winfo_height() + 2)
    finally:
        m.grab_release()



# ---------------------------------------------------------------- small widgets
class Chip(ctk.CTkFrame):
    """A small summary pill: colored dot plus a short text."""

    def __init__(self, master):
        super().__init__(master, corner_radius=16, fg_color=SURFACE, border_width=1, border_color=BORDER)
        self.dot = ctk.CTkFrame(self, width=9, height=9, corner_radius=5, fg_color=STATUS["not_checked"]["dot"])
        self.dot.grid(row=0, column=0, padx=(14, 7), pady=9)
        self.label = ctk.CTkLabel(self, text="", font=font(13), text_color=TEXT)
        self.label.grid(row=0, column=1, padx=(0, 14), pady=7)
        self.value = None

    def set(self, text, dot):
        if (text, dot) != self.value:          # only touch the widget when something changed
            self.value = (text, dot)
            self.label.configure(text=text)
            self.dot.configure(fg_color=dot)


class Dialog(ctk.CTkToplevel):
    """Base for the small windows: title, explanation and a button bar."""

    def __init__(self, master, title, w, h, text="", modal=True):
        super().__init__(master)
        self.title(title)
        self.configure(fg_color=BG)
        icon_later(self)
        place_dialog(self, master, w, h)
        ctk.CTkLabel(self, text=title, font=font(20, "bold"), text_color=TEXT, anchor="w").pack(fill="x", padx=28, pady=(24, 2))
        self.info = ctk.CTkLabel(self, text=text, font=font(13), text_color=MUTED, anchor="w", justify="left",
                                 wraplength=w - 60)
        self.info.pack(fill="x", padx=28)
        self.bar = ctk.CTkFrame(self, fg_color="transparent")          # packed first so it always fits
        self.bar.pack(side="bottom", fill="x", padx=28, pady=(8, 22))
        self.error = ctk.CTkLabel(self, text="", font=font(13), text_color=RED_TEXT, anchor="w", wraplength=w - 60, justify="left")
        self.error.pack(side="bottom", fill="x", padx=28, pady=(8, 0))
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=28, pady=(16, 0))
        self.bind("<Escape>", lambda e: self.destroy())
        self.after(150, lambda: self._grab(modal))

    def _grab(self, modal):
        try:
            self.transient(self.master)
            if modal:
                self.grab_set()
            self.focus_force()
        except tk.TclError:
            pass


def text_block(master):
    """A read-only text box (one widget for a whole block of findings). Returns (frame, text)."""
    card = ctk.CTkFrame(master, corner_radius=14, fg_color=SURFACE, border_width=1, border_color=BORDER)
    card.grid_columnconfigure(0, weight=1)
    card.grid_rowconfigure(0, weight=1)
    text = tk.Text(card, wrap="word", relief="flat", borderwidth=0, highlightthickness=0, padx=16, pady=12, height=6,
                   font=(FONT, 10), cursor="arrow", spacing1=1, spacing3=2)
    text.grid(row=0, column=0, sticky="nsew", padx=(4, 0), pady=4)
    scroll = ctk.CTkScrollbar(card, command=text.yview, corner_radius=6)
    scroll.grid(row=0, column=1, sticky="ns", padx=(2, 6), pady=8)
    text.configure(yscrollcommand=scroll.set, state="disabled")
    theme_text(text)
    return card, text


def theme_text(text):
    text.configure(bg=col(SURFACE), fg=col(TEXT), selectbackground=col(ACCENT_SOFT), selectforeground=col(TEXT),
                   insertbackground=col(TEXT))
    text.tag_configure("title", font=(FONT, 12, "bold"))
    text.tag_configure("bold", font=(FONT, 10, "bold"))
    text.tag_configure("muted", foreground=col(MUTED))
    text.tag_configure("small", foreground=col(MUTED), font=(FONT, 9))
    text.tag_configure("error", foreground=col(RED_TEXT))
    for risk, pair in RISK_COLOR.items():
        text.tag_configure(risk, foreground=col(pair), font=(FONT, 10, "bold"))


def fill_text(text, parts):
    """parts = [(text, tags)]. Replaces the whole content in one go."""
    text.configure(state="normal")
    text.delete("1.0", "end")
    for chunk, tags in parts:
        text.insert("end", chunk, tags)
    text.configure(state="disabled")
    text.yview_moveto(0)


# ---------------------------------------------------------------- edit devices dialog
class DeviceEditor(ctk.CTkToplevel):
    def __init__(self, master, devices, on_save):
        super().__init__(master)
        self.on_save = on_save
        self.title("Edit devices")
        self.configure(fg_color=BG)
        icon_later(self)
        self.resizable(False, False)
        place_dialog(self, master, 580, 560)
        self.rows = []

        ctk.CTkLabel(self, text="Edit devices", font=font(20, "bold"), text_color=TEXT, anchor="w").pack(
            fill="x", padx=28, pady=(24, 2))
        ctk.CTkLabel(self, text=f"Add up to {MAX_DEVICES} approved lab devices. Changes are checked straight away.",
                     font=font(13), text_color=MUTED, anchor="w").pack(fill="x", padx=28)

        panel = ctk.CTkScrollableFrame(self, corner_radius=14, fg_color=SURFACE, border_width=1, border_color=BORDER)
        panel.pack(fill="both", expand=True, padx=28, pady=(18, 0))
        panel.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkLabel(panel, text="Device name", font=font(12), text_color=MUTED, anchor="w").grid(
            row=0, column=0, sticky="w", padx=(18, 6), pady=(16, 4))
        ctk.CTkLabel(panel, text="IP address", font=font(12), text_color=MUTED, anchor="w").grid(
            row=0, column=1, sticky="w", padx=6, pady=(16, 4))
        self.panel = panel

        self.add_btn = ctk.CTkButton(panel, text="Add device", height=34, corner_radius=8, fg_color="transparent",
                                     border_width=1, border_color=BORDER, text_color=TEXT, hover_color=SURFACE_2,
                                     font=font(13), command=self.add_row)
        self.error = ctk.CTkLabel(self, text="", font=font(13), text_color=RED_TEXT, anchor="w",
                                  wraplength=520, justify="left")
        self.error.pack(fill="x", padx=28, pady=(10, 0))

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=28, pady=(10, 22))
        primary(bar, "Save changes", 130, self.save).pack(side="right")
        secondary(bar, "Cancel", 100, self.destroy).pack(side="right", padx=(0, 10))

        for name, ip in devices:
            self.add_row(name, ip)
        if not devices:
            self.add_row()
        self._layout()

        self.bind("<Escape>", lambda e: self.destroy())
        self.after(150, self._grab)

    def _grab(self):
        try:
            self.transient(self.master)
            self.grab_set()
            self.focus_force()
        except tk.TclError:
            pass

    def _layout(self):
        for i, (_, name_e, ip_e, rm) in enumerate(self.rows):
            name_e.grid(row=i + 1, column=0, sticky="ew", padx=(18, 6), pady=5)
            ip_e.grid(row=i + 1, column=1, sticky="ew", padx=6, pady=5)
            rm.grid(row=i + 1, column=2, padx=(0, 18), pady=5)
        self.add_btn.grid(row=len(self.rows) + 1, column=0, columnspan=3, sticky="w", padx=18, pady=(10, 16))
        self.add_btn.configure(state="normal" if len(self.rows) < MAX_DEVICES else "disabled")

    def add_row(self, name="", ip=""):
        if len(self.rows) >= MAX_DEVICES:
            return
        name_e = ctk.CTkEntry(self.panel, height=36, corner_radius=8, font=font(13), fg_color=BG,
                              border_color=BORDER, text_color=TEXT, placeholder_text="dev1")
        ip_e = ctk.CTkEntry(self.panel, height=36, corner_radius=8, font=font(13), fg_color=BG,
                            border_color=BORDER, text_color=TEXT, placeholder_text="192.168.145.11")
        if name:
            name_e.insert(0, name)
        if ip:
            ip_e.insert(0, ip)
        key = object()
        rm = ctk.CTkButton(self.panel, text="Remove", width=70, height=36, corner_radius=8, fg_color="transparent",
                           text_color=MUTED, hover_color=SURFACE_2, font=font(13),
                           command=lambda: self.remove_row(key))
        for entry in (name_e, ip_e):
            entry.bind("<Return>", lambda e: self.save())
        self.rows.append((key, name_e, ip_e, rm))
        self._layout()

    def remove_row(self, key):
        for row in list(self.rows):
            if row[0] is key:
                for widget in row[1:]:
                    widget.destroy()
                self.rows.remove(row)
        self._layout()

    def _fail(self, message, entry=None):
        self.error.configure(text=message)
        if entry is not None:
            entry.configure(border_color=STATUS["no_response"]["dot"])
            entry.focus_set()

    def save(self):
        self.error.configure(text="")
        for _, name_e, ip_e, _ in self.rows:
            name_e.configure(border_color=BORDER)
            ip_e.configure(border_color=BORDER)

        devices, seen = [], set()
        for _, name_e, ip_e, _ in self.rows:
            name, ip = name_e.get().strip(), ip_e.get().strip()
            if not name and not ip:
                continue
            if not NAME_RE.match(name):
                return self._fail("Names can use letters, numbers, spaces, dots, dashes and underscores, up to 20 characters.", name_e)
            if name.lower() in seen:
                return self._fail(f"The name {name} is used twice. Each device needs its own name.", name_e)
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                return self._fail(f"{ip or 'An empty address'} is not a valid IPv4 address. Use the form 192.168.145.11.", ip_e)
            seen.add(name.lower())
            devices.append((name, ip))
        if not devices:
            return self._fail("Add at least one device.")

        problem = self.on_save(devices)
        if problem:
            return self._fail(problem)
        self.destroy()


# ---------------------------------------------------------------- find devices dialog
class DiscoveryDialog(Dialog):
    """Looks for devices on the PC's own network and lets the user tick the ones to monitor."""

    def __init__(self, master, existing, on_add, on_manual):
        super().__init__(master, "Find devices", 760, 600,
                         "Looking for devices on your network. This can take up to a minute.", modal=False)
        self.on_add, self.on_manual, self.existing = on_add, on_manual, list(existing)
        self.q, self.found, self.ticked = queue.Queue(), [], set()
        self.free = max(0, MAX_DEVICES - len(existing))
        self.body.grid_columnconfigure(0, weight=1)
        self.body.grid_rowconfigure(0, weight=1)
        heads = {"tick": ("", 40, False), "name": ("Suggested name", 170, False), "ip": ("IP address", 130, False),
                 "type": ("Looks like", 200, True), "vendor": ("Maker", 160, True)}
        card, self.tree = table(self.body, tuple(heads), heads, select="none")
        card.grid(row=0, column=0, sticky="nsew")
        self.tree.bind("<Button-1>", self._click)
        self.add_btn = primary(self.bar, "Add ticked", 130, self.add, state="disabled")
        self.add_btn.pack(side="right")
        secondary(self.bar, "Cancel", 100, self.destroy).pack(side="right", padx=(0, 10))
        secondary(self.bar, "Add manually", 120, self.manual).pack(side="right", padx=(0, 10))
        threading.Thread(target=self._work, daemon=True).start()
        self.after(300, self._poll)

    def _work(self):
        try:
            self.q.put(("ok", discovery.discover()))
        except Exception as e:
            self.q.put(("err", str(e) or "The network scan failed."))

    def _poll(self):
        if not self.winfo_exists():
            return
        try:
            kind, data = self.q.get_nowait()
        except queue.Empty:
            self.after(300, self._poll)
            return
        if kind == "err":
            self.info.configure(text=data, text_color=RED_TEXT)
        else:
            self.fill(data)

    def fill(self, result):
        have = {ip for _, ip in self.existing}
        found = [d for d in result["devices"] if d["ip"] not in have]
        self.info.configure(text=f"Found {plural(len(found), 'new device')} on {result['network']}. "
                                 f"Tick the ones to monitor ({plural(self.free, 'free place')}). Click a row to tick it.")
        taken = {n.lower() for n, _ in self.existing}
        for i, d in enumerate(found):
            name = discovery.suggest_name(d, taken)
            iid = str(i)
            if i < self.free:
                self.ticked.add(iid)
            self.tree.insert("", "end", iid=iid, values=(TICK if iid in self.ticked else NO_TICK, name, d["ip"], d["type"], d["vendor"]))
            self.found.append((iid, name, d["ip"]))
        if not found:
            self.info.configure(text=f"No new devices were found on {result['network']}.")
        self.add_btn.configure(state="normal" if found else "disabled")

    def _click(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.ticked ^= {iid}
        self.tree.set(iid, "tick", TICK if iid in self.ticked else NO_TICK)

    def add(self):
        chosen = [(n, ip) for iid, n, ip in self.found if iid in self.ticked]
        if not chosen:
            self.error.configure(text="Tick at least one device.")
            return
        if len(chosen) > self.free:
            self.error.configure(text=f"Only {self.free} places are free. Untick {len(chosen) - self.free}.")
            return
        problem = self.on_add(self.existing + chosen)
        if problem:
            self.error.configure(text=problem)
        else:
            self.destroy()

    def manual(self):
        self.destroy()
        self.on_manual()


# ---------------------------------------------------------------- scan results window
class ResultsWindow(ctk.CTkToplevel):
    """Left: one row per device. Right: the selected device's result drawn as one text block."""

    def __init__(self, master, app, select=None):
        super().__init__(master)
        self.app = app
        self.title("Scan results")
        self.configure(fg_color=BG)
        icon_later(self)
        self.minsize(820, 480)
        place_dialog(self, master, 1060, 720, third=4)
        self.current, self.view, self.show_all, self.drawn = None, None, False, None

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=28, pady=(24, 0))
        ctk.CTkLabel(top, text="Scan results", font=font(20, "bold"), text_color=TEXT, anchor="w").pack(anchor="w")
        self.sub = ctk.CTkLabel(top, text="", font=font(13), text_color=MUTED, anchor="w", justify="left", wraplength=900)
        self.sub.pack(anchor="w")

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=28, pady=(14, 22))
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        heads = {"name": ("Device", 125, True), "risk": ("Risk", 100, False), "scan": ("Last scan", 150, False)}
        card, self.tree = table(body, tuple(heads), heads)
        card.grid(row=0, column=0, sticky="nsw", padx=(0, 14))
        self.tree.bind("<<TreeviewSelect>>", self._selected)

        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        head = ctk.CTkFrame(right, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        head.grid_columnconfigure(0, weight=1)
        self.h_name = ctk.CTkLabel(head, text="", font=font(17, "bold"), text_color=TEXT, anchor="w")
        self.h_name.grid(row=0, column=0, sticky="w")
        self.switch = ctk.CTkSegmentedButton(head, values=list(VIEWS), font=font(12), height=30,
                                             corner_radius=8, fg_color=SURFACE_2, selected_color=ACCENT,
                                             selected_hover_color=ACCENT_HOVER, unselected_color=SURFACE_2,
                                             unselected_hover_color=BORDER, text_color=TEXT, command=self._switch)
        self.switch.grid(row=0, column=1, sticky="e")
        card2, self.text = text_block(right)
        card2.grid(row=1, column=0, sticky="nsew")
        bar = ctk.CTkFrame(right, fg_color="transparent")
        bar.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        self.more_btn = secondary(bar, "Show all findings", 150, self._toggle_more)
        self.more_btn.pack(side="left")
        self.accept_btn = secondary(bar, "Accept as normal", 140, self._accept)
        self.accept_btn.pack(side="right")
        self.deep_btn = secondary(bar, "Deep scan this device", 170, self._deep)
        self.deep_btn.pack(side="right", padx=(0, 10))

        self.bind("<Escape>", lambda e: self.destroy())
        self.fill_list(select)
        self.after(150, self._front)

    def _front(self):
        try:
            self.lift()
            self.focus_force()
        except tk.TclError:
            pass

    # ---- data
    def _entry(self, name):
        with shared.LOCK:
            return dict(shared.STATE["scans"].get(name) or {}), shared.STATE["busy"].get(name)

    def fill_list(self, select=None):
        self.sub.configure(text=f"Risks come from {rules.count()} known risky services and ports covered. "
                                "Unverified means the service is not in the list yet. Quick scans run every 30 minutes.")
        rows = []
        for name, ip in self.app.devices:
            entry, busy = self._entry(name)
            res = scanflow.shown(entry)
            risk = scanflow.device_risk(entry) or "Not scanned"
            scan = f"Scanning ({busy})" if busy else (f"{res['scan_type']}, {shared.age_text(res['scan']['scanned_at'])}" if res else "Not yet")
            rows.append((RISK_ORDER.get(risk, 9), name, risk, scan))
        rows.sort(key=lambda r: (r[0], r[1].lower()))
        keep = select or self.current or (self.tree.selection() or [None])[0]
        self.tree.delete(*self.tree.get_children())
        for _, name, risk, scan in rows:
            self.tree.insert("", "end", iid=name, values=(name, risk, scan), tags=(risk,))
        for risk, pair in RISK_COLOR.items():
            self.tree.tag_configure(risk, foreground=col(pair))
        if keep and self.tree.exists(keep):
            target = keep
        else:
            target = rows[0][1] if rows else None
        if target:
            self.tree.selection_set(target)
            self.tree.see(target)
            if target != self.current:
                self._open(target)
        else:
            self.current = None
            self.h_name.configure(text="No devices")
            fill_text(self.text, [("Add devices first.", "muted")])

    def on_scan(self, name):
        self.fill_list()
        if name == self.current:
            self.draw()

    def _selected(self, _event=None):
        sel = self.tree.selection()
        if sel and sel[0] != self.current:
            self._open(sel[0])

    def _open(self, name):
        self.current, self.view, self.show_all = name, None, False
        self.draw()

    def _result(self):
        entry, busy = self._entry(self.current)
        if self.view is None:
            res = scanflow.shown(entry)
            self.view = res["scan_type"] if res else QUICK
        return entry.get(self.view), entry, busy

    def draw(self):
        if not self.current:
            return
        res, entry, busy = self._result()
        ip = dict(self.app.devices).get(self.current, "")
        sig = (self.current, self.view, res["scan"]["scanned_at"] if res else None, self.show_all, busy, dark())
        if sig == self.drawn:
            return                                   # nothing changed: do not redraw
        self.drawn = sig
        self.h_name.configure(text=f"{self.current}   {ip}")
        self.switch.set(f"{self.view} scan")
        parts = []
        if busy:
            parts.append((f"A {busy.lower()} scan of this device is running now.\n\n", "muted"))
        if not res:
            parts.append((f"No {self.view} scan yet. ", ""))
            parts.append(({QUICK: "Quick scans run by themselves every 30 minutes once scanning is allowed. ",
                           DEEP: "Choose Deep scan this device to run one. ",
                           UDP: "UDP scans run by themselves once a day once scanning is allowed. "}[self.view], "muted"))
            if any(entry.values()):
                parts.append(("Another scan is available: use the switch above.", "muted"))
            fill_text(self.text, parts)
            self.more_btn.configure(state="disabled", text="Show all findings")
            self.accept_btn.configure(state="disabled")
            return
        scan = res["scan"]
        parts.append((f"{res['risk']}\n", ("title", res["risk"]) if res["risk"] in RISK_COLOR else ("title",)))
        parts.append((res["summary"] + "\n", ""))
        if scan.get("note"):
            parts.append((scan["note"] + "\n", "muted"))
        if res.get("problem"):
            parts.append((res["problem"] + "\n", "error"))
        parts.append((f"{res['scan_type']} scan finished {scan['scanned_at']} ({shared.age_text(scan['scanned_at'])}). ", "small"))
        if res["scan_type"] == QUICK:
            parts.append(("A quick scan checks every port that has a rule and the 200 most common ports.\n", "small"))
        elif res["scan_type"] == UDP:
            parts.append(("A UDP scan checks the services that use UDP, for example SNMP and TFTP. A silent port is unknown, "
                          "not safe.\n", "small"))
        else:
            parts.append(("A deep scan checks every port that has a rule, the 1,000 most common ports and the operating system.\n", "small"))
        findings = res["findings"]
        shown = findings if self.show_all else findings[:TOP_FINDINGS]
        if findings:
            parts.append(("\n", ""))
        for f in shown:
            parts.append((f"{f['risk']}", (f["risk"],)))
            parts.append((f"   {f.get('where') or 'Port ' + str(f['port'])}: {f['title']}\n", ("bold",)))
            parts.append((f"Why it matters: {f['meaning']}\nHow to fix it: {f['action']}\n", ("muted",)))
            if f.get("sure"):                        # results saved by older versions do not have it
                parts.append((f"How sure: {f['sure']}\n", ("muted",)))
            for ref in f.get("references", ()):
                parts.append((f"Reference: {ref['text']}\n{ref['url']}\n", ("small",)))
            parts.append(("\n", ""))
        hidden = len(findings) - len(shown)
        if hidden > 0:
            parts.append((f"{plural(hidden, 'more finding')} not shown. Choose Show all findings.\n", "small"))
        fill_text(self.text, parts)
        self.more_btn.configure(state="normal" if len(findings) > TOP_FINDINGS else "disabled",
                                text="Show top findings" if self.show_all else f"Show all {len(findings)} findings")
        self.accept_btn.configure(state="normal" if scan["status"] == "ok" else "disabled")

    # ---- buttons
    def _switch(self, value):
        self.view = VIEWS[value]
        self.show_all = False
        self.draw()

    def _toggle_more(self):
        self.show_all = not self.show_all
        self.draw()

    def _accept(self):
        if self.current and self.view:
            self.app.accept_baseline(self.current, self.view)
            self.drawn = None
            self.draw()

    def _deep(self):
        if self.current:
            self.app.deep_scan([self.current])
            self.drawn = None
            self.after(200, self.draw)

    def apply_theme(self):
        theme_text(self.text)
        for risk, pair in RISK_COLOR.items():
            self.tree.tag_configure(risk, foreground=col(pair))
        self.drawn = None
        self.draw()


# ---------------------------------------------------------------- rules dialogs
class RulesProblems(Dialog):
    def __init__(self, master, path, problems):
        super().__init__(master, "File requires revision", 720, 520,
                         f"{os.path.basename(path)} was not used and nothing was changed. "
                         f"Fix the rows and columns below, then upload the file again.")
        self.body.grid_columnconfigure(0, weight=1)
        self.body.grid_rowconfigure(0, weight=1)
        card, text = text_block(self.body)
        card.grid(row=0, column=0, sticky="nsew")
        parts = [(f"{plural(len(problems), 'problem')} found:\n\n", "bold")]
        parts += [(p + "\n", "") for p in problems[:300]]
        if len(problems) > 300:
            parts.append((f"... and {len(problems) - 300} more.\n", "muted"))
        parts.append(("\nThe first row must be: " + ",".join(rules.COLUMNS) + "\n"
                      "risk is High, Medium, Low or Unverified. opens_incident is yes or no.", "muted"))
        fill_text(text, parts)
        primary(self.bar, "Close", 100, self.destroy).pack(side="right")


class RestoreDialog(Dialog):
    def __init__(self, master, on_restore):
        super().__init__(master, "Restore previous rules", 640, 500,
                         "A copy of your own rules is saved before every upload or restore (the newest 20 are kept). "
                         "Choose the copy to put back. The current rules are saved first, so this can be undone.")
        self.on_restore = on_restore
        self.body.grid_columnconfigure(0, weight=1)
        self.body.grid_rowconfigure(0, weight=1)
        heads = {"when": ("Saved at", 220, True), "rules": ("Rules in the file", 140, False), "file": ("File", 220, True)}
        card, self.tree = table(self.body, tuple(heads), heads)
        card.grid(row=0, column=0, sticky="nsew")
        self.backups = {b["path"]: b for b in rules.list_backups()}
        for b in self.backups.values():
            self.tree.insert("", "end", iid=b["path"], values=(b["when"], b["rules"], b["name"]))
        if not self.backups:
            self.error.configure(text="There are no saved copies yet. A copy is made the first time you upload rules.", text_color=MUTED)
        primary(self.bar, "Restore selected", 150, self.restore, state="normal" if self.backups else "disabled").pack(side="right")
        secondary(self.bar, "Cancel", 100, self.destroy).pack(side="right", padx=(0, 10))

    def restore(self):
        sel = self.tree.selection()
        if not sel:
            self.error.configure(text="Choose a saved copy first.", text_color=RED_TEXT)
            return
        b = self.backups[sel[0]]
        if not messagebox.askyesno("Restore previous rules", f"Put back the rules saved at {b['when']} "
                                   f"({b['rules']} in the file)?\n\nBuilt-in rules stay. Your current rules are saved first.", parent=self):
            return
        self.destroy()
        self.on_restore(b)


# ---------------------------------------------------------------- local mailbox
class MailboxDialog(Dialog):
    """The alert emails kept by the built-in mail server (local_mail.py). New messages show up by themselves."""

    def __init__(self, master):
        super().__init__(master, "Mailbox", 900, 660, self._status(master.svc.mailbox_url), modal=False)
        self.body.grid_columnconfigure(0, weight=1)
        self.body.grid_rowconfigure(0, weight=2)
        self.body.grid_rowconfigure(1, weight=3)
        heads = {"when": ("Received", 165, False), "subject": ("Subject", 430, True), "sender": ("From", 230, False)}
        card, self.tree = table(self.body, tuple(heads), heads)
        card.grid(row=0, column=0, sticky="nsew")
        tcard, self.text = text_block(self.body)
        tcard.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        self.tree.bind("<<TreeviewSelect>>", self._show)
        primary(self.bar, "Close", 100, self.destroy).pack(side="right")
        self.test_btn = secondary(self.bar, "Send test message", 160, self.test)
        self.test_btn.pack(side="left")
        if not local_mail.running():
            self.test_btn.configure(state="disabled")
        self.newest = None
        self.fill()
        self.after(3000, self._watch)

    @staticmethod
    def _status(url):
        if not local_mail.running():
            return local_mail.STATE["error"] or "The local mailbox is off. Switch it on in Settings > Local mailbox."
        text = (f"The built-in mail server runs on this PC only ({local_mail.address()}). Every alert email is kept "
                f"here (the newest {local_mail.KEEP}).")
        if url:
            text += (f" Other devices read the same messages in a browser at {url} with the mailbox password "
                     "(not the web page's password).")
            if mail_web is None or not mail_web.has_password():
                text += " Set that password first: Settings > Local mailbox."
        elif mail_web is not None and mail_web.STATE["error"]:
            text += " " + mail_web.STATE["error"]
        return text

    def fill(self):
        msgs = local_mail.list_messages(500)
        keep = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for m in msgs:
            self.tree.insert("", "end", iid=m["id"], values=(m["when"], m["subject"], m["sender"]))
        self.newest = msgs[0]["id"] if msgs else None
        if not msgs:
            fill_text(self.text, [("No messages yet. ", "bold"),
                                  ("Every new incident is sent here. Choose Send test message to try it.", "muted")])
        elif keep and self.tree.exists(keep[0]):
            self.tree.selection_set(keep[0])
        else:
            self.tree.selection_set(msgs[0]["id"])           # shows the newest message

    def _watch(self):
        if not self.winfo_exists():
            return
        newest = local_mail.list_messages(1)
        if (newest[0]["id"] if newest else None) != self.newest:
            self.fill()
        self.after(3000, self._watch)

    def _show(self, _event=None):
        sel = self.tree.selection()
        m = local_mail.read(sel[0]) if sel else None
        if m is None:
            return
        fill_text(self.text, [(m["subject"] + "\n", "title"), (f"From {m['sender']}   To {m['to']}\n", "muted"),
                              (f"Received {m['when']}\n\n", "muted"), (m["body"], "")])

    def apply_theme(self):
        theme_text(self.text)
        self._show()

    def test(self):
        self.test_btn.configure(state="disabled")
        self.error.configure(text="Sending a test message...", text_color=MUTED)
        result = queue.Queue()
        threading.Thread(target=lambda: result.put(local_mail.send_test()), daemon=True).start()

        def wait():
            if not self.winfo_exists():
                return
            try:
                problem = result.get_nowait()
            except queue.Empty:
                self.after(150, wait)
                return
            self.test_btn.configure(state="normal")
            if problem:
                self.error.configure(text=f"Not delivered: {problem}", text_color=RED_TEXT)
            else:
                self.error.configure(text="Delivered. It is the newest message in the list.", text_color=col(GREEN_TEXT))
                self.tree.selection_set(())
                self.fill()
        wait()


class MailboxPasswordDialog(Dialog):
    """Sets the password of the mailbox page (separate from the web page's admin and viewer passwords)."""

    def __init__(self, master, on_saved):
        super().__init__(master, "Mailbox password", 520, 360,
                         "Other devices sign in to the mailbox page with this password. It is not the web page's "
                         "password. Saving it signs out every open mailbox session.")
        self.on_saved = on_saved
        self.body.grid_columnconfigure(1, weight=1)
        self.pw, self.pw2 = (ctk.CTkEntry(self.body, height=34, corner_radius=8, font=font(13), fg_color=SURFACE,
                                          border_color=BORDER, text_color=TEXT, show="*") for _ in range(2))
        for i, (label, e) in enumerate((("New password", self.pw), ("Repeat it", self.pw2))):
            ctk.CTkLabel(self.body, text=label, font=font(13), text_color=MUTED, anchor="w").grid(
                row=i, column=0, sticky="w", padx=(0, 12), pady=6)
            e.grid(row=i, column=1, sticky="ew", pady=6)
        primary(self.bar, "Save", 100, self.save).pack(side="right")
        secondary(self.bar, "Cancel", 100, self.destroy).pack(side="right", padx=(0, 10))
        self.bind("<Return>", lambda e: self.save())
        self.after(200, self.pw.focus_set)

    def save(self):
        pw = self.pw.get()
        if pw != self.pw2.get():
            self.error.configure(text="The two passwords do not match.", text_color=RED_TEXT)
            return
        try:
            problem = mail_web.save_password(pw)
        except OSError as e:
            problem = f"Could not save it ({e})."
        if problem:
            self.error.configure(text=problem, text_color=RED_TEXT)
            return
        events.audit("PASSWORD_CHANGED", events.desktop_actor(), "desktop", target="mailbox")
        self.destroy()
        self.on_saved()


# ---------------------------------------------------------------- settings dialog
class SettingsDialog(Dialog):
    """Running in the background (tray) and email alerts. Saved in settings.json."""

    SECURITY = {"STARTTLS (port 587)": "starttls", "SSL (port 465)": "ssl", "None": "none"}
    BIND = {"All my networks": "all", "This PC only": "local"}

    def __init__(self, master, app):
        super().__init__(master, "Settings", 640, 700, "These settings are saved in settings.json next to the program.")
        self.app = app
        cfg = app.svc.cfg
        body = ctk.CTkScrollableFrame(self.body, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(1, weight=1)
        r = 0

        def heading(text):
            nonlocal r
            ctk.CTkLabel(body, text=text, font=font(15, "bold"), text_color=TEXT, anchor="w").grid(
                row=r, column=0, columnspan=2, sticky="w", pady=(10 if r else 0, 6))
            r += 1

        def check(text, value):
            nonlocal r
            var = tk.BooleanVar(value=value)
            ctk.CTkCheckBox(body, text=text, variable=var, font=font(13), text_color=TEXT, fg_color=ACCENT,
                            hover_color=ACCENT_HOVER).grid(row=r, column=0, columnspan=2, sticky="w", pady=4)
            r += 1
            return var

        def note(text):
            nonlocal r
            ctk.CTkLabel(body, text=text, font=font(12), text_color=MUTED, anchor="w", justify="left",
                         wraplength=540).grid(row=r, column=0, columnspan=2, sticky="w", pady=(0, 4))
            r += 1

        def entry(label, value, show=""):
            nonlocal r
            ctk.CTkLabel(body, text=label, font=font(13), text_color=MUTED, anchor="w").grid(row=r, column=0, sticky="w", padx=(0, 12), pady=4)
            e = ctk.CTkEntry(body, height=34, corner_radius=8, font=font(13), fg_color=BG, border_color=BORDER,
                             text_color=TEXT, show=show)
            e.insert(0, str(value))
            e.grid(row=r, column=1, sticky="ew", pady=4)
            r += 1
            return e

        heading("Running in the background")
        self.tray_var = check("Closing the window keeps monitoring running in the tray", cfg["close_to_tray"])
        self.popup_var = check("Show a short message next to the tray icon for every new incident", cfg["tray_popups"])
        if not app.tray.running:
            note("The tray icon is not available on this computer, so closing the window stops the monitor. "
                 "Run build.bat again to install it.")

        heading("Email alerts")
        note("Sends an email for every new incident and for a device that seems to have moved. Incidents that happen "
             "together are sent as one email. Gmail and Outlook need an app password, not the normal password.")
        self.mail_var = check("Send email alerts", cfg["email_enabled"])
        self.resolved_var = check("Also send an email when an incident is resolved", cfg["email_resolved"])
        self.host = entry("Mail server", cfg["smtp_host"])
        self.port = entry("Port", cfg["smtp_port"])
        ctk.CTkLabel(body, text="Security", font=font(13), text_color=MUTED, anchor="w").grid(row=r, column=0, sticky="w", pady=4)
        self.security = ctk.CTkSegmentedButton(body, values=list(self.SECURITY), font=font(12), height=32,
                                               corner_radius=8, fg_color=SURFACE_2, selected_color=ACCENT,
                                               selected_hover_color=ACCENT_HOVER, unselected_color=SURFACE_2,
                                               unselected_hover_color=BORDER, text_color=TEXT)
        self.security.set(next(k for k, v in self.SECURITY.items() if v == cfg["smtp_security"]))
        self.security.grid(row=r, column=1, sticky="w", pady=4)
        r += 1
        self.user = entry("User name", cfg["smtp_user"])
        self.password = entry("Password", cfg["smtp_password"], show="*")
        self.sender = entry("From", cfg["mail_from"])
        self.to = entry("Send to", cfg["mail_to"])
        note("Several addresses can be separated with commas. From can stay empty when the user name is an email address.")

        heading("Local mailbox")
        note("A small mail server starts with the app and keeps every alert email in a mailbox on this PC (Mailbox "
             "button). No mail account is needed. The mail server listens on this PC only (127.0.0.1), so nobody on "
             "the network can send mail into it.")
        self.local_var = check("Start the built-in mail server and keep a local mailbox", cfg["local_mailbox"])
        self.local_port = entry("Mail server port", cfg["local_mail_port"])
        note("The mailbox page lets other devices read the mailbox in a browser. It is separate from the web page: its "
             "own address, its own password, HTTPS only (the same certificate as the web page). Changes to the ports "
             "and switches here apply after a restart.")
        self.page_var = check("Let other devices read the mailbox in a browser (mailbox page)", cfg["mailbox_page"])
        self.page_port = entry("Mailbox page port", cfg["mailbox_page_port"])
        ctk.CTkLabel(body, text="Listen on", font=font(13), text_color=MUTED, anchor="w").grid(row=r, column=0, sticky="w", pady=4)
        self.page_bind = ctk.CTkSegmentedButton(body, values=list(self.BIND), font=font(12), height=32,
                                                corner_radius=8, fg_color=SURFACE_2, selected_color=ACCENT,
                                                selected_hover_color=ACCENT_HOVER, unselected_color=SURFACE_2,
                                                unselected_hover_color=BORDER, text_color=TEXT)
        self.page_bind.set(next(k for k, v in self.BIND.items() if v == cfg["mailbox_page_bind"]))
        self.page_bind.grid(row=r, column=1, sticky="w", pady=4)
        r += 1
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.grid(row=r, column=1, sticky="w", pady=(2, 2))
        r += 1
        secondary(row, "Set mailbox password...", 190, self.set_mailbox_password).pack(side="left")
        self.mail_pw_label = ctk.CTkLabel(body, text=self._mailbox_password_text(), font=font(12), text_color=MUTED,
                                          anchor="w", justify="left", wraplength=380)
        self.mail_pw_label.grid(row=r, column=1, sticky="w", pady=(0, 6))
        r += 1

        heading("Web page")
        note("With HTTPS on, the connection to the web page is encrypted. Browsers warn once because this app makes its "
             "own certificate: open the certificate details in the browser and check that its SHA-256 fingerprint is "
             "the one below. With HTTPS off, other PCs can only use the viewer pages. Changes here apply after a restart.")
        self.https_var = check("Use HTTPS (encrypted, recommended)", cfg["web_https"])
        self.code_var = check("Admins also type a one-time code sent to the local mailbox (recommended)",
                              cfg["admin_login_code"])
        note("After the right admin password, the web page asks for a 6-digit code that the app sends to its local "
             "mailbox (Mailbox window here, or the mailbox page). A stolen password alone is then not enough. While the "
             "local mailbox is off, admins cannot sign in to the web page (the desktop app always works). Applied at once.")
        self.web_port = entry("Port", cfg["web_port"])
        ctk.CTkLabel(body, text="Listen on", font=font(13), text_color=MUTED, anchor="w").grid(row=r, column=0, sticky="w", pady=4)
        self.bind_btn = ctk.CTkSegmentedButton(body, values=list(self.BIND), font=font(12), height=32,
                                               corner_radius=8, fg_color=SURFACE_2, selected_color=ACCENT,
                                               selected_hover_color=ACCENT_HOVER, unselected_color=SURFACE_2,
                                               unselected_hover_color=BORDER, text_color=TEXT)
        self.bind_btn.set(next(k for k, v in self.BIND.items() if v == cfg["web_bind"]))
        self.bind_btn.grid(row=r, column=1, sticky="w", pady=4)
        r += 1
        self.fingerprint = entry("Certificate", self._fingerprint())
        self.fingerprint.configure(state="readonly")
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.grid(row=r, column=1, sticky="w", pady=(2, 6))
        r += 1
        secondary(row, "Make new certificate", 180, self.new_certificate).pack(side="left")

        heading("Tamper-evident log")
        note("Every incident change and every admin action (logins, device edits, rules, Accept as normal, settings) is "
             "written to journal/events.jsonl, chained with a secret key. The log is checked at start and every hour; "
             "a change made outside the app opens a High incident. Alert emails carry an anchor: paste one here to "
             "check that the log was not rewritten after that email.")
        self.log_label = ctk.CTkLabel(body, text=self._log_text(), font=font(12), text_color=MUTED, anchor="w",
                                      justify="left", wraplength=540)
        self.log_label.grid(row=r, column=0, columnspan=2, sticky="w", pady=(0, 6))
        r += 1
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.grid(row=r, column=0, columnspan=2, sticky="w", pady=(0, 6))
        r += 1
        secondary(row, "Check the log now", 160, self.check_log).pack(side="left")
        self.accept_btn = secondary(row, "Accept the current files...", 200, self.accept_log)
        self.accept_btn.pack(side="left", padx=(10, 0))
        if not events.STATE["problems"]:
            self.accept_btn.configure(state="disabled")
        self.anchor = entry("Anchor from an email", "")
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.grid(row=r, column=1, sticky="w", pady=(2, 6))
        r += 1
        secondary(row, "Check anchor", 130, self.check_anchor).pack(side="left")

        primary(self.bar, "Save", 100, self.save).pack(side="right")
        secondary(self.bar, "Cancel", 100, self.destroy).pack(side="right", padx=(0, 10))
        self.test_btn = secondary(self.bar, "Send test email", 150, self.test)
        self.test_btn.pack(side="left")

    def _values(self):
        cfg = dict(self.app.svc.cfg)
        try:
            port = int(self.port.get().strip())
        except ValueError:
            port = 0
        cfg.update(close_to_tray=self.tray_var.get(), tray_popups=self.popup_var.get(),
                   email_enabled=self.mail_var.get(), email_resolved=self.resolved_var.get(),
                   smtp_host=self.host.get().strip(), smtp_port=port, smtp_security=self.SECURITY[self.security.get()],
                   smtp_user=self.user.get().strip(), smtp_password=self.password.get(),
                   mail_from=self.sender.get().strip(), mail_to=self.to.get().strip())
        try:
            web_port = int(self.web_port.get().strip())
        except ValueError:
            web_port = 0
        cfg.update(web_https=self.https_var.get(), web_port=web_port, web_bind=self.BIND[self.bind_btn.get()],
                   admin_login_code=self.code_var.get())
        try:
            local_port = int(self.local_port.get().strip())
        except ValueError:
            local_port = 0
        try:
            page_port = int(self.page_port.get().strip())
        except ValueError:
            page_port = 0
        cfg.update(local_mailbox=self.local_var.get(), local_mail_port=local_port, mailbox_page=self.page_var.get(),
                   mailbox_page_port=page_port, mailbox_page_bind=self.BIND[self.page_bind.get()])
        return cfg

    # ---- the mailbox page password
    @staticmethod
    def _mailbox_password_text():
        if mail_web is None:
            return "The mailbox page is not available (run build.bat again)."
        return "Password is set." if mail_web.has_password() else "No password yet: other devices cannot sign in."

    def set_mailbox_password(self):
        if mail_web is None:
            self.error.configure(text="The mailbox page is not available. Run build.bat again.", text_color=RED_TEXT)
            return
        MailboxPasswordDialog(self, self._mailbox_password_saved)

    def _mailbox_password_saved(self):
        self.mail_pw_label.configure(text=self._mailbox_password_text())
        self.error.configure(text="Mailbox password saved. Every open mailbox session was signed out.",
                             text_color=col(GREEN_TEXT))
        self.app._refresh_footer()

    # ---- web page certificate (NM-SEC-02)
    @staticmethod
    def _fingerprint():
        try:
            import web
            fp = web.certificate_fingerprint()
        except Exception:
            fp = ""
        return f"SHA-256 {fp}" if fp else "Made the first time the web page starts with HTTPS"

    def new_certificate(self):
        if not messagebox.askyesno("Make new certificate", "Make a new HTTPS certificate for the web page? Browsers "
                                   "will warn once more, and the fingerprint changes.", parent=self):
            return
        try:
            import web
            fp = web.new_certificate()
        except Exception as e:
            self.error.configure(text=f"Could not make the certificate ({e}).", text_color=RED_TEXT)
            return
        events.audit("CERTIFICATE_RENEWED", events.desktop_actor(), "desktop", fingerprint=fp)
        self.fingerprint.configure(state="normal")
        self.fingerprint.delete(0, "end")
        self.fingerprint.insert(0, f"SHA-256 {fp}")
        self.fingerprint.configure(state="readonly")
        self.error.configure(text="New certificate made. Restart Network Monitor so the web page uses it.",
                             text_color=col(GREEN_TEXT))

    # ---- tamper-evident log (NM-SEC-04)
    @staticmethod
    def _log_text():
        st = events.STATE
        if events.JOURNAL is None:
            return "The tamper-evident log is not running."
        if st["ok"] is None:
            return f"Not checked yet. Current anchor: {events.head()}"
        if st["ok"]:
            return f"OK: checked {st['checked_at']}. Current anchor: {st['head']}"
        more = f" (and {len(st['problems']) - 3} more)" if len(st["problems"]) > 3 else ""
        return f"PROBLEM, checked {st['checked_at']}: " + "; ".join(st["problems"][:3]) + more

    def check_log(self):
        problems = self.app.svc.check_integrity()
        self.log_label.configure(text=self._log_text(), text_color=RED_TEXT if problems else MUTED)
        self.accept_btn.configure(state="normal" if problems else "disabled")

    def accept_log(self):
        problems = list(events.STATE["problems"])
        if not problems:
            return
        if not messagebox.askyesno("Accept the current incident files",
                                   "Only do this after you checked every difference listed. The incident files are "
                                   "then treated as correct from now on, and this decision is written to the log.\n\n"
                                   + "\n".join(problems[:10]), parent=self):
            return
        left = self.app.svc.accept_integrity(problems)
        self.log_label.configure(text=self._log_text(), text_color=RED_TEXT if left else MUTED)
        self.accept_btn.configure(state="normal" if left else "disabled")

    def check_anchor(self):
        text = self.anchor.get().strip()
        if not text:
            self.error.configure(text="Paste an anchor from an alert email, for example #1042 9f3a1c0b", text_color=RED_TEXT)
            return
        ok = events.check_anchor(text)
        events.audit("ANCHOR_CHECKED", events.desktop_actor(), "desktop", anchor=text, result="ok" if ok else "not found")
        self.error.configure(text=("The anchor is in the log, so nothing up to that email was changed." if ok else
                                   "Anchor not found: the log was cut or rewritten after that email, or the anchor was "
                                   "copied wrong."), text_color=col(GREEN_TEXT) if ok else RED_TEXT)

    def test(self):
        cfg = self._values()
        problem = mailer.problem_with(cfg)
        if problem:
            self.error.configure(text=problem, text_color=RED_TEXT)
            return
        self.error.configure(text="Sending a test email...", text_color=MUTED)
        self.test_btn.configure(state="disabled")
        result = queue.Queue()
        threading.Thread(target=lambda: result.put(mailer.send_test(cfg)), daemon=True).start()

        def wait():
            if not self.winfo_exists():
                return
            try:
                problem = result.get_nowait()
            except queue.Empty:
                self.after(200, wait)
                return
            self.test_btn.configure(state="normal")
            if problem:
                self.error.configure(text=f"Not sent: {problem}", text_color=RED_TEXT)
            else:
                self.error.configure(text=f"Sent to {cfg['mail_to']}. Check the inbox (and the spam folder).",
                                     text_color=col(GREEN_TEXT))
        wait()

    def save(self):
        cfg = self._values()
        problem = settings.port_problem(cfg)
        if problem:
            self.error.configure(text=problem, text_color=RED_TEXT)
            return
        web_changed = any(cfg[k] != self.app.svc.cfg.get(k)
                          for k in ("web_https", "web_port", "web_bind", "local_mailbox", "local_mail_port",
                                    "mailbox_page", "mailbox_page_port", "mailbox_page_bind"))
        if cfg["email_enabled"]:
            problem = mailer.problem_with(cfg)
            if problem:
                self.error.configure(text=problem, text_color=RED_TEXT)
                return
        try:
            self.app.svc.save_settings(cfg)
        except OSError as e:
            self.error.configure(text=f"Could not save settings.json ({e}).", text_color=RED_TEXT)
            return
        self.app._alert("Settings saved. Restart Network Monitor to apply the web page and mailbox changes." if web_changed
                        else "Settings saved.", 12 if web_changed else 5, error=False)
        self.destroy()


# ---------------------------------------------------------------- main window
class App(ctk.CTk):
    def __init__(self, svc, start_hidden=False):
        super().__init__()
        self.svc = svc
        ctk.set_appearance_mode(svc.cfg["theme"])
        self.title("Network Monitor")
        self.configure(fg_color=BG)
        try:
            self.scale = ctk.ScalingTracker.get_window_scaling(self)
        except Exception:
            self.scale = 1.0
        sw, sh = int(self.winfo_screenwidth() / self.scale), int(self.winfo_screenheight() / self.scale)
        w, h = min(1280, sw - 20), min(860, sh - 70)          # fit small or scaled-up screens
        self.minsize(min(1000, w), min(620, h))
        self.geometry(f"{w}x{h}+{max((sw - w) // 2, 0)}+{max((sh - h - 40) // 3, 0)}")
        if sh < 820:
            self.after(50, self._maximize)
        self._set_icon()

        self.shown_rows = {}        # device name -> (values, tag) on screen, so unchanged rows are not touched
        self.ticked = set()
        self.table_rows = None
        self.alert_until = 0
        self.editor = self.results_win = self.discovery_win = self.mailbox_win = None
        self.consent_asked = False
        self.tray_cmds = queue.Queue()
        self.told_tray = False

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=3)
        self.grid_rowconfigure(5, weight=2)
        self._style_tree()
        self._build_header()
        self._build_summary()
        self._build_banner()
        self._build_devices()
        self._build_history()
        self._build_footer()
        self._style_tree()
        self._fill_devices()
        self._refresh_summary()

        svc.listeners.append(self._on_service)
        svc.start()
        self._refresh_footer()
        self.tray = tray.Tray(self.tray_cmds.put, lambda: self.svc.paused, lambda: bool(shared.WEB["port"]),
                              lambda: local_mail.running())
        self.tray.start()
        self.protocol("WM_DELETE_WINDOW", self._close_button)
        self.after(120, self._poll)
        self.after(30000, self._age_tick)
        if start_hidden and self.tray.running:
            self.withdraw()

        if svc.load_problem:
            self._alert(svc.load_problem)
        if shared.WEB["error"]:
            self.after(700, lambda: self._alert(shared.WEB["error"], 15))
        elif shared.WEB["first_run"]:
            self.after(700, lambda: self._alert(f"Open {shared.web_url('localhost')} on this PC to set the admin password for the web page.", 20, error=False))
        if not self.devices and not start_hidden:
            self.after(400, self.open_discovery)
        elif not svc.has_consent() and not start_hidden:
            self.after(900, self._ask_scan_permission)

    # the window reads these from the service
    devices = property(lambda self: self.svc.devices)
    snaps = property(lambda self: self.svc.snaps)
    open_map = property(lambda self: self.svc.open_map)
    reports = property(lambda self: self.svc.reports)
    busy = property(lambda self: self.svc.busy)

    def _maximize(self):
        try:
            self.state("zoomed")
        except tk.TclError:
            pass

    def _set_icon(self):
        icon_later(self)

    # ---- layout
    def _build_header(self):
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", padx=32, pady=(24, 0))
        bar.grid_columnconfigure(0, weight=1)

        left = ctk.CTkFrame(bar, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w")
        try:                                    # the program logo next to the title
            logo = ctk.CTkImage(light_image=tray.make_icon(False, 96), size=(46, 46))
            ctk.CTkLabel(left, text="", image=logo, width=46).pack(side="left", padx=(0, 14))
        except Exception:                       # no Pillow: the title alone is fine
            pass
        words = ctk.CTkFrame(left, fg_color="transparent")
        words.pack(side="left")
        ctk.CTkLabel(words, text="Network Monitor", font=font(26, "bold"), text_color=TEXT, anchor="w").pack(anchor="w")
        ctk.CTkLabel(words, text=f"Pings every device every {monitor.INTERVAL} s and quick-scans it every "
                                 f"{scheduler.QUICK_EVERY // 60} min.",
                     font=font(13), text_color=MUTED, anchor="w").pack(anchor="w", pady=(2, 0))

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.grid(row=0, column=1, sticky="e")
        self.countdown = ctk.CTkLabel(right, text="Starting", font=font(13), text_color=MUTED, width=140, anchor="e")
        self.countdown.grid(row=0, column=0, padx=(0, 16))
        self.pause_btn = primary(right, "Pause", 96, self.toggle_pause)
        self.pause_btn.grid(row=0, column=1, padx=(0, 8))
        secondary(right, "Check now", 104, self.check_now).grid(row=0, column=2, padx=(0, 8))
        self.devices_btn = secondary(right, "Devices \u25be", 110, self.devices_menu)
        self.devices_btn.grid(row=0, column=3, padx=(0, 8))
        secondary(right, "Settings", 96, self.open_settings).grid(row=0, column=4, padx=(0, 18))
        self.theme = ctk.CTkSwitch(right, text="Dark", font=font(13), text_color=MUTED, progress_color=ACCENT,
                                   command=self._toggle_theme, width=46)
        if self.svc.cfg["theme"] == "dark":
            self.theme.select()
        self.theme.grid(row=0, column=5)

    def _build_summary(self):
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.grid(row=1, column=0, sticky="ew", padx=32, pady=(18, 0))
        row.grid_columnconfigure(4, weight=1)
        self.chip_ok, self.chip_down, self.chip_wait, self.chip_inc = (Chip(row) for _ in range(4))
        for i, chip in enumerate((self.chip_ok, self.chip_down, self.chip_wait, self.chip_inc)):
            chip.grid(row=0, column=i, padx=(0, 10))
        tools = ctk.CTkFrame(row, fg_color="transparent")
        tools.grid(row=0, column=4, sticky="e")
        secondary(tools, "Find devices", 110, self.open_discovery).grid(row=0, column=0, padx=(0, 8))
        self.deep_btn = secondary(tools, "Deep scan  ▾", 120, self.deep_menu)
        self.deep_btn.grid(row=0, column=1, padx=(0, 8))
        secondary(tools, "Scan results", 112, self.open_results).grid(row=0, column=2, padx=(0, 8))
        secondary(tools, "Mailbox", 92, self.open_mailbox).grid(row=0, column=3, padx=(0, 8))
        self.rules_btn = secondary(tools, "Rules  ▾", 92, self.rules_menu)
        self.rules_btn.grid(row=0, column=4)

    def _build_banner(self):
        self.banner = ctk.CTkFrame(self, corner_radius=12, fg_color=ACCENT_SOFT, border_width=1, border_color=ACCENT)
        self.banner.grid_columnconfigure(0, weight=1)
        self.banner_text = ctk.CTkLabel(self.banner, text="", font=font(13), text_color=TEXT, anchor="w", justify="left",
                                        wraplength=760)
        self.banner_text.grid(row=0, column=0, sticky="w", padx=18, pady=12)
        secondary(self.banner, "Keep old address", 140, lambda: self.answer_move(False)).grid(row=0, column=1, padx=(0, 8))
        primary(self.banner, "Use new address", 140, lambda: self.answer_move(True)).grid(row=0, column=2, padx=(0, 14))
        self.banner_move = None

    def _build_devices(self):
        heads = {"tick": ("", 40, False), "name": ("Device", 150, True), "ip": ("IP address", 125, False),
                 "status": ("Status", 135, False), "last": ("Last check", 95, False), "prev": ("Before that", 175, False),
                 "incident": ("Open incidents", 165, True), "risk": ("Scan risk", 100, False), "scan": ("Last scan", 170, False)}
        self.dev_card, self.dev_tree = table(self, tuple(heads), heads)
        self.dev_card.grid(row=3, column=0, sticky="nsew", padx=32, pady=(14, 0))
        self.dev_tree.heading("tick", text=NO_TICK, command=self._tick_all)
        self.dev_tree.bind("<Button-1>", self._dev_click)
        self.dev_tree.bind("<Double-1>", self._dev_double)
        self.empty_devices = ctk.CTkLabel(self.dev_card, text="No devices yet. Choose Find devices or Edit devices.",
                                          font=font(14), text_color=MUTED, fg_color=SURFACE)

    def _build_history(self):
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=4, column=0, sticky="ew", padx=32, pady=(18, 8))
        top.grid_columnconfigure(0, weight=1)
        self.history_title = ctk.CTkLabel(top, text="Incident history", font=font(18, "bold"), text_color=TEXT, anchor="w")
        self.history_title.grid(row=0, column=0, sticky="w")
        self.filter = ctk.CTkSegmentedButton(top, values=["All", "Open", "Resolved"], font=font(13), height=32,
                                             corner_radius=8, fg_color=SURFACE_2, selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
                                             unselected_color=SURFACE_2, unselected_hover_color=BORDER,
                                             text_color=TEXT, command=lambda v: self._refresh_table(force=True))
        self.filter.set("All")
        self.filter.grid(row=0, column=1, padx=(0, 10))
        secondary(top, "Export CSV", 112, self.export_csv).grid(row=0, column=2)

        heads = {"id": ("Incident", 185, False), "device": ("Device", 120, False), "type": ("Problem", 200, False),
                 "status": ("Status", 85, False), "detected": ("Started", 150, False), "recovered": ("Recovered", 150, False),
                 "found": ("Found by", 80, False), "details": ("Details", 300, True)}
        self.inc_card, self.tree = table(self, tuple(heads), heads)
        self.inc_card.grid(row=5, column=0, sticky="nsew", padx=32)
        self.empty_table = ctk.CTkLabel(self.inc_card, text="", font=font(14), text_color=MUTED, fg_color=SURFACE)

    def _build_footer(self):
        foot = ctk.CTkFrame(self, fg_color="transparent")
        foot.grid(row=6, column=0, sticky="ew", padx=32, pady=(10, 14))
        foot.grid_columnconfigure(0, weight=1)
        self.status_line = ctk.CTkLabel(foot, text="Starting", font=font(12), text_color=MUTED, anchor="w",
                                        justify="left", wraplength=640)     # long messages wrap, never run into the right side
        self.status_line.grid(row=0, column=0, sticky="w")
        self.web_label = ctk.CTkLabel(foot, text=f"Saved in {monitor.DATA_DIR}", font=font(12), text_color=MUTED, anchor="e",
                                      justify="right", wraplength=520)
        self.web_label.grid(row=0, column=1, sticky="e")

    # ---- table styling
    def _style_tree(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.layout("Mon.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Mon.Treeview", background=col(SURFACE), fieldbackground=col(SURFACE), foreground=col(TEXT),
                        borderwidth=0, relief="flat", rowheight=int(30 * self.scale), font=(FONT, 10))
        style.configure("Mon.Treeview.Heading", background=col(SURFACE_2), foreground=col(MUTED), relief="flat",
                        borderwidth=0, font=(FONT, 9, "bold"), padding=(12, 8))
        style.map("Mon.Treeview", background=[("selected", col(ACCENT_SOFT))], foreground=[("selected", col(TEXT))])
        style.map("Mon.Treeview.Heading", background=[("active", col(SURFACE_2))])
        if hasattr(self, "tree"):
            self.tree.tag_configure("open", foreground=col(RED_TEXT))
            self.tree.tag_configure("resolved", foreground=col(TEXT))
        if hasattr(self, "dev_tree"):
            self.dev_tree.tag_configure("reachable", foreground=col(TEXT))
            self.dev_tree.tag_configure("no_response", foreground=col(RED_TEXT))
            self.dev_tree.tag_configure("not_checked", foreground=col(MUTED))

    def _toggle_theme(self):
        theme = "dark" if self.theme.get() else "light"
        ctk.set_appearance_mode(theme)
        self._style_tree()
        for win in (self.results_win, self.mailbox_win):
            if win is not None and win.winfo_exists():
                win.apply_theme()
        try:
            self.svc.save_settings(dict(self.svc.cfg, theme=theme))
        except OSError:
            pass

    # ---- device table
    def _row(self, name, ip):
        snap = self.snaps.get(name, {})
        status = snap.get("status", "not_checked")
        last = hhmmss(snap["time"]) if snap.get("time") not in (None, "never") else "Not yet"
        prev = f"{STATUS[snap['prev_status']]['label']} at {hhmmss(snap['prev_time'])}" if snap.get("prev_status") else "None yet"
        opened = self.open_map.get(name, [])
        if opened:
            first = min(r["detected_at"] for r in opened)
            incident = f"{len(opened)} open, since {hhmmss(first)}" if len(opened) > 1 else f"Since {hhmmss(first)}"
        else:
            incident = "None"
        with shared.LOCK:
            entry = shared.STATE["scans"].get(name)
            res, risk = scanflow.shown(entry), scanflow.device_risk(entry) or "-"
        busy = self.busy.get(name)
        if busy:
            scan = f"Scanning ({busy})..."
        elif res:
            scan = f"{res['scan_type']}, {shared.age_text(res['scan']['scanned_at'])}"
        else:
            scan = "Not yet"
        tick = TICK if name in self.ticked else NO_TICK
        return (tick, name, ip, "●  " + STATUS[status]["label"], last, prev, incident, risk, scan), status

    def _update_row(self, name):
        ip = dict(self.devices).get(name)
        if ip is None or not self.dev_tree.exists(name):
            return
        row = self._row(name, ip)
        if self.shown_rows.get(name) != row:      # only touch rows whose text changed
            self.shown_rows[name] = row
            self.dev_tree.item(name, values=row[0], tags=(row[1],))

    def _fill_devices(self):
        self.dev_tree.delete(*self.dev_tree.get_children())
        self.shown_rows = {}
        for name, ip in self.devices:
            self.dev_tree.insert("", "end", iid=name, values=("",) * 9)
            self._update_row(name)
        if self.devices:
            self.empty_devices.place_forget()
        else:
            self.empty_devices.place(relx=0.5, rely=0.55, anchor="center")

    def _dev_click(self, event):
        if self.dev_tree.identify_region(event.x, event.y) != "cell" or self.dev_tree.identify_column(event.x) != "#1":
            return
        name = self.dev_tree.identify_row(event.y)
        if name:
            self.ticked ^= {name}
            self._update_row(name)
            self._tick_heading()

    def _tick_all(self):
        names = {n for n, _ in self.devices}
        self.ticked = set() if names and self.ticked >= names else names
        for n in names:
            self._update_row(n)
        self._tick_heading()

    def _tick_heading(self):
        names = {n for n, _ in self.devices}
        self.dev_tree.heading("tick", text=TICK if names and self.ticked >= names else NO_TICK)

    def _dev_double(self, event):
        if self.dev_tree.identify_column(event.x) == "#1":
            return
        name = self.dev_tree.identify_row(event.y)
        if name:
            self.open_results(name)

    def _refresh_summary(self):
        names = [n for n, _ in self.devices]
        counts = {"reachable": 0, "no_response": 0, "not_checked": 0}
        for n in names:
            counts[self.snaps.get(n, {}).get("status", "not_checked")] += 1
        self.chip_ok.set(f"{counts['reachable']} reachable", STATUS["reachable"]["dot"])
        self.chip_down.set(f"{counts['no_response']} no response", STATUS["no_response"]["dot"])
        self.chip_wait.set(f"{counts['not_checked']} not yet checked", STATUS["not_checked"]["dot"])
        open_count = sum(len(self.open_map.get(n, [])) for n in names)
        self.chip_inc.set(f"{plural(open_count, 'open incident')}",
                          STATUS["no_response"]["dot"] if open_count else STATUS["not_checked"]["dot"])
        if hasattr(self, "tray"):
            self.tray.set_count(open_count)

    # ---- incident table
    def _refresh_table(self, force=False):
        mode = self.filter.get()
        rows = [r for r in self.reports
                if mode == "All" or (mode == "Open" and r["status"] == "Open") or (mode == "Resolved" and r["status"] == "Resolved")]
        if rows == self.table_rows and not force:
            return
        self.table_rows = rows
        self.tree.delete(*self.tree.get_children())
        for r in reversed(rows):
            self.tree.insert("", "end", tags=("open" if r["status"] == "Open" else "resolved",),
                             values=(r["incident_id"], r["device_name"], r["incident_type"], r["status"], r["detected_at"],
                                     r["resolved_at"] or "Still open", r.get("found_by", ""), r["details"]))
        total = len(self.reports)
        self.history_title.configure(text=f"Incident history ({total})" if total else "Incident history")
        if rows:
            self.empty_table.place_forget()
        else:
            self.empty_table.configure(text="No incidents yet. An incident opens when a reachable device stops answering "
                                            "or a scan finds a problem." if not self.reports else "No incidents match this filter.")
            self.empty_table.place(relx=0.5, rely=0.55, anchor="center")

    # ---- what the service reports
    def _poll(self):
        self.svc.pump()
        try:
            while True:
                self._tray_command(self.tray_cmds.get_nowait())
        except queue.Empty:
            pass
        self._tick()
        self.after(120, self._poll)

    def _on_service(self, kind, *data):
        if kind == "rows":
            for name in data[0]:
                self._update_row(name)
            self._refresh_summary()
        elif kind == "devices":
            self.ticked &= {n for n, _ in self.devices}
            self._fill_devices()
            self._tick_heading()
            self._refresh_summary()
        elif kind == "incidents":
            self._refresh_summary()
            self._refresh_table()
        elif kind == "moves":
            self._show_move()
        elif kind == "scan":
            if self.results_win is not None and self.results_win.winfo_exists():
                self.results_win.on_scan(data[0])
        elif kind == "alert":
            self._alert(*data)
        elif kind == "integrity":
            self._refresh_footer()
            if events.STATE["problems"]:
                self._alert("Log integrity problem: incident data was changed outside the app. See the incident list "
                            "and Settings > Tamper-evident log.", 30)
        elif kind == "new":
            opened = [r for event, r in data[0] if event == "opened"]
            if opened and self.svc.cfg["tray_popups"] and self.tray.running and not self._visible():
                first = opened[0]
                text = f"{first['device_name']}: {first['incident_type']}"
                if len(opened) > 1:
                    text += f" (and {len(opened) - 1} more)"
                self.tray.notify(text)

    def _refresh_footer(self):
        svc, st = self.svc, events.STATE
        lines = []
        if svc.web_url:
            lines.append(f"Web page: {svc.web_url}")
        elif shared.WEB.get("busy"):
            lines.append(f"Web page: OFF (port {svc.cfg['web_port']} busy)")
        if local_mail.running():
            if svc.mailbox_url:
                ready = mail_web is not None and mail_web.has_password()
                lines.append(f"Mailbox page: {svc.mailbox_url}" + ("" if ready else " (set its password in Settings)"))
            elif svc.cfg["mailbox_page"]:
                lines.append("Mailbox page: OFF (see Mailbox)")
            else:
                lines.append("Mailbox: on, this PC only")
        elif svc.cfg["local_mailbox"]:
            lines.append("Mailbox: OFF (see Mailbox)")
        if events.JOURNAL is not None:
            state = "not checked yet" if st["ok"] is None else ("OK" if st["ok"] else "PROBLEM")
            lines.append(f"Log integrity: {state} ({events.head()})")
        lines.append(f"Saved in {monitor.DATA_DIR}")
        self.web_label.configure(text="\n".join(lines))

    def _visible(self):
        try:
            return self.state() == "normal" or self.state() == "zoomed"
        except tk.TclError:
            return False

    def _tick(self):
        svc = self.svc
        if svc.paused:
            text = "Paused"
        elif svc.checking:
            text = "Checking devices"
        elif svc.deadline:
            text = f"Next check in {max(0, int(svc.deadline - time.time() + 0.999))} s"
        else:
            text = "Starting"
        if self.countdown.cget("text") != text:
            self.countdown.configure(text=text)
        if time.time() > self.alert_until:
            if svc.last_round:
                text = f"Last check finished at {hhmmss(svc.last_round)}"
            elif not self.devices:
                text = "Add devices to start monitoring"
            else:
                text = "Starting"
            if self.status_line.cget("text") != text:
                self.status_line.configure(text=text, text_color=MUTED)

    def _age_tick(self):
        """Scan ages ('5 min ago') change slowly: refresh them every 30 seconds."""
        for name, _ in self.devices:
            self._update_row(name)
        self.after(30000, self._age_tick)

    def _alert(self, text, seconds=12, error=True):
        try:
            self.status_line.configure(text=text, text_color=RED_TEXT if error else MUTED)
        except tk.TclError:                 # the window was closed (for example Quit from the tray during a question)
            return
        self.alert_until = time.time() + seconds

    # ---- tray and closing
    def _tray_command(self, cmd):
        if cmd == "open":
            self.show_window()
        elif cmd == "web":
            if shared.WEB["port"]:
                open_path(shared.web_url("localhost"))
        elif cmd == "mailbox":                  # the mailbox page in the browser; the Mailbox window if the page is off
            if mail_web is not None and mail_web.STATE["port"]:
                url = mail_web.url("localhost") + "/"
                if not open_path(url):
                    self.show_window()
                    self._alert("Could not open the mailbox browser. Open " + url + " manually.", seconds=25)
            elif local_mail.running():
                self.show_window()
                self.open_mailbox()
                self._alert("Mailbox website is off. Enable it in Settings > Local mailbox.", seconds=25)
        elif cmd == "pause":
            self.toggle_pause()
        elif cmd == "quit":
            self.quit_app()

    def show_window(self):
        self.deiconify()
        self.lift()
        try:
            self.focus_force()
        except tk.TclError:
            pass

    def _close_button(self):
        if self.svc.cfg["close_to_tray"] and self.tray.running:
            self.withdraw()
            if not self.told_tray:
                self.told_tray = True
                self.tray.notify("Still monitoring in the background. Use the tray icon to open the window or quit.")
            return
        self.quit_app()

    def quit_app(self):
        self.tray.stop()
        self.svc.stop()
        self.destroy()

    # ---- actions
    def toggle_pause(self):
        paused = not self.svc.paused
        self.svc.set_paused(paused)
        self.pause_btn.configure(text="Resume" if paused else "Pause")
        self.tray.refresh_menu()
        if paused:
            self._alert("Paused. Pings and automatic quick scans are stopped until you choose Resume.", 8, error=False)

    def check_now(self):
        self.svc.check_now()
        self._alert("Checking all devices now", 4, error=False)

    def open_editor(self):
        if self.editor is not None and self.editor.winfo_exists():
            self.editor.focus_force()
            return
        self.editor = DeviceEditor(self, self.devices, self.save_devices)

    def devices_menu(self):
        popup_menu(self, self.devices_btn, [
            (f"{len(self.devices)} of {MAX_DEVICES} devices", None),
            None,
            ("Edit devices...", self.open_editor),
            ("Upload device list (CSV)...", self.upload_devices),
            ("Empty device list...", self.empty_devices),
            None,
            ("Restore a saved device list...", self.restore_devices),
        ])

    def upload_devices(self, folder=None):
        path = filedialog.askopenfilename(parent=self, title="Upload device list (CSV file)", initialdir=folder,
                                          filetypes=[("CSV file", "*.csv"), ("All files", "*.*")])
        if not path:
            return
        if not messagebox.askyesno("Replace the device list?",
                                   f"The devices in {os.path.basename(path)} will REPLACE all "
                                   f"{len(self.devices)} current devices.\n\n"
                                   "A copy of the current list is saved first.\n\nContinue?",
                                   icon="warning", parent=self):
            return
        problems, saved = self.svc.upload_devices(path)
        if problems:
            shown = "\n".join(problems[:12]) + (f"\n...and {len(problems) - 12} more." if len(problems) > 12 else "")
            messagebox.showerror("Device list not uploaded",
                                 f"Nothing was changed. Fix these lines and upload again:\n\n{shown}", parent=self)
            return
        changed = bool(self.svc.devices)
        if changed and not self.svc.has_consent() and not self.consent_asked:
            self.after(400, self._ask_scan_permission)
        messagebox.showinfo("Device list replaced",
                            f"{len(self.svc.devices)} devices are monitored now.\n\n"
                            f"The previous list was saved in:\n{saved or '(there was no previous list)'}", parent=self)

    def empty_devices(self):
        if not self.devices:
            self._alert("The device list is already empty.", 6, error=False)
            return
        if not messagebox.askyesno("Empty the device list?",
                                   f"All {len(self.devices)} devices will be removed and NOTHING will be monitored "
                                   "until you add devices again.\n\n"
                                   "A copy of the current list is saved first, so you can upload it again later.\n\n"
                                   "Empty the device list?", icon="warning", default="no", parent=self):
            return
        problem, saved = self.svc.empty_devices()
        if problem:
            self._alert(problem)
            return
        messagebox.showinfo("Device list emptied", f"The previous list was saved in:\n{saved}", parent=self)

    def restore_devices(self):
        """Picks one of the saved lists. There is no "open folder" button on purpose: Explorer runs as the normal user
        and would offer to give that user permanent access to the private data folder."""
        os.makedirs(devices_io.BACKUP_DIR, exist_ok=True)
        self.upload_devices(folder=devices_io.BACKUP_DIR)

    def open_settings(self):
        SettingsDialog(self, self)

    def save_devices(self, devices):
        changed = any(dict(self.devices).get(n) != ip for n, ip in devices)
        problem = self.svc.save_devices(devices)
        if problem is None and changed and not self.svc.has_consent() and not self.consent_asked:
            self.after(400, self._ask_scan_permission)
        return problem

    # ---- scanning
    def _consent(self):
        if self.svc.has_consent():
            return True
        self.consent_asked = True
        ok = messagebox.askyesno("Before you scan", CONSENT_TEXT + "\n\nDo you want to continue?", parent=self)
        if ok:
            self.svc.give_consent()
        return ok

    def _ask_scan_permission(self):
        if self._consent():
            self._alert("Scanning is allowed. Quick scans run by themselves now.", 8, error=False)
        else:
            self._alert("Automatic quick scans are off until you allow scanning (choose Deep scan or Find devices).", 15)

    def deep_menu(self):
        if not self.devices:
            self._alert("Add devices first.", 5)
            return
        names = [n for n, _ in self.devices]
        ticked = [n for n in names if n in self.ticked]
        sel = [s for s in self.dev_tree.selection() if s in names]
        popup_menu(self, self.deep_btn, [
            (f"Deep scan all devices ({len(names)})", lambda: self.deep_scan(names)),
            (f"Deep scan ticked devices ({len(ticked)})" if ticked else "Deep scan ticked devices (tick some first)",
             (lambda: self.deep_scan(ticked)) if ticked else None),
            (f"Deep scan selected device ({sel[0]})" if sel else "Deep scan selected device (click a device first)",
             (lambda: self.deep_scan(sel[:1])) if sel else None),
        ])

    def deep_scan(self, names):
        if names and self._consent():
            self.svc.deep_scan(names)

    def open_discovery(self):
        if self.discovery_win is not None and self.discovery_win.winfo_exists():
            self.discovery_win.focus_force()
            return
        if not self._consent():
            if not self.devices:
                self.open_editor()
            return
        self.discovery_win = DiscoveryDialog(self, self.devices, self.save_devices, self.open_editor)

    def open_results(self, select=None):
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.fill_list(select)
            self.results_win.focus_force()
            return
        self.results_win = ResultsWindow(self, self, select)

    def open_mailbox(self):
        if self.mailbox_win is not None and self.mailbox_win.winfo_exists():
            self.mailbox_win.fill()
            self.mailbox_win.focus_force()
            return
        self.mailbox_win = MailboxDialog(self)

    def accept_baseline(self, name, kind):
        self.svc.accept_baseline(name, kind)

    # ---- a device found at a new address
    def _show_move(self):
        moves = self.svc.pending_moves()
        if not moves:
            self.banner.grid_remove()
            self.banner_move = None
            return
        name = sorted(moves)[0]
        m = moves[name]
        self.banner_move = (name, m["new_ip"])
        more = f"   ({len(moves) - 1} more waiting)" if len(moves) > 1 else ""
        self.banner_text.configure(text=f"{name} stopped answering at {m['old_ip']}, but the same network card "
                                        f"(MAC {m['mac']}) now answers at {m['new_ip']}. Use the new address? "
                                        f"Only say yes if you expected this; a MAC address can be copied.{more}")
        self.banner.grid(row=2, column=0, sticky="ew", padx=32, pady=(14, 0))
        if self.tray.running and not self._visible():
            self.tray.notify(f"{name} may have moved to {m['new_ip']}. Open the window to confirm.")

    def answer_move(self, confirm):
        if self.banner_move:
            self.svc.answer_move(confirm, *self.banner_move)

    # ---- rules
    def rules_menu(self):
        popup_menu(self, self.rules_btn, [
            (f"{rules.count()} known risky services and ports covered", None),
            None,
            ("Upload rules...", self.upload_rules),
            ("Restore previous rules...", self.restore_rules),
        ])

    def upload_rules(self):
        path = filedialog.askopenfilename(parent=self, title="Upload rules (CSV file)",
                                          filetypes=[("CSV file", "*.csv"), ("All files", "*.*")])
        if not path:
            return
        try:
            result = rules.merge_file(path)
        except (OSError, rules.RulesError) as e:
            self._alert(f"The rules could not be saved ({e}). Close my_rules.csv in Excel and try again.")
            return
        if not result["ok"]:
            events.audit("RULES_UPLOAD_REJECTED", events.desktop_actor(), "desktop", result="refused",
                         file=os.path.basename(path), first_problem=result["problems"][0] if result["problems"] else "")
            RulesProblems(self, path, result["problems"])
            return
        try:
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            digest = ""
        events.audit("RULES_UPLOADED", events.desktop_actor(), "desktop", file=os.path.basename(path), sha256=digest,
                     replaced=result["replaced"], added=result["added"])
        monitor.log_text(f"{monitor.now()} | RULES      | uploaded {os.path.basename(path)}: "
                         f"{result['replaced']} replaced, {result['added']} added")
        messagebox.showinfo("Rules updated",
                            f"{result['replaced']} replaced, {result['added']} added.\n"
                            f"{result['total']} known risky services and ports are covered now.\n\n"
                            f"The old rules were saved in:\n{result['backup_dir']}\n\n"
                            "The new rules are used from the next scan.", parent=self)

    def restore_rules(self):
        RestoreDialog(self, self._do_restore)

    def _do_restore(self, backup):
        try:
            result = rules.restore(backup["path"])
        except (OSError, rules.RulesError) as e:
            self._alert(f"The rules could not be restored ({e}). Close my_rules.csv in Excel and try again.")
            return
        if not result["ok"]:
            RulesProblems(self, backup["path"], result["problems"])
            return
        events.audit("RULES_RESTORED", events.desktop_actor(), "desktop", backup=backup["name"])
        monitor.log_text(f"{monitor.now()} | RULES      | restored {backup['name']}")
        messagebox.showinfo("Rules restored", f"The rules saved at {backup['when']} are back.\n"
                            f"{result['total']} known risky services and ports are covered now.\n\n"
                            f"The rules you had before were saved in:\n{result['backup_dir']}", parent=self)

    # ---- export
    def export_csv(self):
        default = f"incident_history_{datetime.now():%Y%m%d_%H%M%S}.csv"
        path = filedialog.asksaveasfilename(parent=self, title="Export incident history", defaultextension=".csv",
                                            filetypes=[("CSV file", "*.csv")], initialfile=default)
        if not path:
            return
        try:
            n = self.svc.export_csv(path)
        except OSError:
            self._alert("Could not save the file. Close it in Excel or choose another name.")
            return
        self._alert(f"Exported {plural(n, 'incident')} (including archived ones) to {os.path.basename(path)}", 8, error=False)
