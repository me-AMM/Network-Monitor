"""The monitor without a window: pings, scans, incidents, email alerts, the web page and its commands.

The Windows service (winservice.py), the window (gui.py) and the server mode (python app.py --headless) all use one Service.
Everything that happens is handed to the listeners on the caller's thread when pump() runs:
    fn(kind, *data)   kind is one of
    "rows"        [names]          devices whose row changed (status, incidents, scan)
    "devices"                      the device list itself changed
    "incidents"                    the incident list changed
    "moves"                        the list of devices waiting for a move confirmation changed
    "scan"        name             a scan of this device started or finished
    "alert"       text, seconds, error
    "new"         [(event, row)]   incidents just opened or resolved (for the tray message)
    "status"      name, ip, before, after     a device's ping status changed
"""
import collections, os, queue, subprocess, threading, time

import data_dir, device_ids, devices_io, discovery, engine_api, events, kinds, mailer, monitor, outside, scanflow, scanner, scheduler, settings, shared, store, users
from worker import MonitorWorker

try:
    import web
except Exception as _err:           # the monitor still works without the web page
    web = None
    shared.WEB["error"] = f"The web page is not available: {_err}"

QUICK, DEEP = scanner.QUICK, scanner.DEEP
INTEGRITY_EVERY = 3600          # seconds between automatic checks of the tamper-evident log
ALIVE_WITHIN = 300              # seconds without a finished round until the heartbeat stops
INTEGRITY_TYPE = "Log integrity problem"
CONSENT_FILE = os.path.join(monitor.DATA_DIR, "scan_consent.txt")
CONSENT_TEXT = ("Only scan devices and networks you own or have written permission to test.\n\n"
                f"Once you agree, the app also runs a quick scan of each device every {scheduler.QUICK_EVERY // 60} minutes "
                "and a UDP scan once a day.")


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def open_path(path):
    """Opens a folder or web address with Windows' own program (Explorer, the browser).

    The app runs as administrator, and a browser started straight from it would run as administrator
    too (some browsers refuse to start that way). Web addresses are handed to explorer.exe instead,
    which passes them to the signed-in user's own desktop, so the browser opens as a normal user."""
    if str(path).lower().startswith(("http://", "https://")):
        try:
            windir = os.environ.get("SystemRoot", r"C:\Windows")
            subprocess.Popen([os.path.join(windir, "explorer.exe"), str(path)], close_fds=True)
            return True
        except OSError:
            pass                                    # fall back to the direct way below
    try:
        os.startfile(path)
        return True
    except (AttributeError, OSError):
        return False


def load_devices():
    """(devices, problem)"""
    try:
        return store.db.devices(), None
    except OSError as e:
        return [], str(e)


def write_devices(devices):
    store.db.save_devices(devices)


def _by(who):
    """(who, where) for the tamper-evident log. who is "web:admin", or None for the desktop window."""
    return (who, "web") if (who or "").startswith("web") else (who or events.desktop_actor(), "desktop")


class Service:
    def __init__(self, cfg=None):
        self.cfg = cfg or settings.load()
        self.events = queue.Queue()
        self.changes = queue.Queue()            # (event, incident) from any thread, via monitor.LISTENERS
        self.listeners = []
        self.stopping = threading.Event()
        self.snaps, self.reports, self.open_map, self.busy = {}, [], {}, {}
        self.deep_running = set()
        self.paused = self.checking = False
        self.last_round = self.deadline = None
        self.worker = self.scans = self.pipe = None
        self.messages = collections.deque(maxlen=5)          # (time, text, error)
        self.web_page = ""
        self.main_thread = None                 # the thread that calls pump()
        self.calls = queue.Queue()              # work from other threads (the web page), see do()
        self.web_url = ""
        self.devices, self.load_problem = load_devices()
        self.ids_retry = None
        if self.devices:                       # an empty or unreadable list says nothing about the devices
            self._save_ids(device_ids.sync, list(self.devices))
        saved_scans = scanflow.load_latest_all()
        with shared.LOCK:
            shared.STATE["devices"] = list(self.devices)
            names = {n for n, _ in self.devices}
            shared.STATE["scans"] = {n: r for n, r in saved_scans.items() if n in names}
        self.pumped_at = self.round_at = None   # when pump() ran, and when a round of pings ended (for the heartbeat)
        tell = (lambda: self.cfg, lambda text: self.events.put(("alert", text)), self.stopping)
        self.mailer, self.telegram = mailer.Mailer(*tell), outside.Telegram(*tell)
        self.heartbeat = outside.Heartbeat(tell[0], self.alive, *tell[1:])

    def _save_ids(self, change, *args):
        """change = device_ids.sync or device_ids.move. When the disk refuses, it is tried again every round."""
        try:
            change(*args)
            self.ids_retry = None
        except OSError:
            self.ids_retry = (change, *args)
            monitor.warn("Could not save the device IDs. It will be tried again. Check the free disk space.")

    # ---- start and stop
    def start(self, web_page="here"):
        """web_page: "here" = in this process, "service" = only the pipe for the web page service (web_service.py), "" = none."""
        monitor.LISTENERS.append(self._on_incident)
        events.audit("APP_STARTED", "engine", "engine", version="4")
        engine_api.API.svc = self
        self.web_page = web_page
        if web_page == "here":
            self.start_web()
        elif web_page == "service":
            import pipe
            self._note_address()
            self.pipe = pipe.Server(engine_api.API.call)       # raises when another program has the name of the pipe
        if events.JOURNAL is not None:
            threading.Thread(target=self._integrity_loop, daemon=True, name="integrity").start()
        self.worker = MonitorWorker(self.devices, self.events)
        self.worker.start()
        self.scans = scheduler.ScanScheduler(on_result=lambda n, r: self.events.put(("scan_done", n, r)),
                                             on_start=lambda n, k: self.events.put(("scan_start", n, k)),
                                             allowed=self.has_consent)
        self.scans.set_devices(self.devices)
        self.scans.note_last_scans()
        self.scans.start()
        for part in (self.mailer, self.telegram, self.heartbeat):
            part.start()

    def start_web(self):
        if web is None:
            return
        web.connect(engine_api.local)
        web.start(self.cfg)
        shared.WEB["first_run"] = not users.has_admin()
        if shared.WEB["port"]:
            host = "localhost" if self.cfg.get("web_bind") == "local" else discovery.local_ip()
            self.web_url = shared.web_url(host)

    def _note_address(self):
        """For the icon next to the clock (service_icon.py), which may not read the settings."""
        try:
            with open(data_dir.ADDRESS_FILE, "w", encoding="ascii") as f:
                f.write(f"{'https' if self.cfg['web_https'] else 'http'}://localhost:{self.cfg['web_port']}")
        except OSError:
            pass                                        # the icon then uses the normal address

    def restart_web(self, after=2):
        """With new settings or a new certificate, once the answer to this request is sent. As a service, the web page notices
        new settings itself (web_service.py)."""
        if self.web_page == "service":
            self._note_address()
        if self.web_page == "here":
            def again():
                if not self.stopping.is_set():
                    web.stop()
                    self.start_web()
                    if self.stopping.is_set():         # the program quit in between: a running server would keep it alive
                        web.stop()
            timer = threading.Timer(after, again)
            timer.daemon = True
            timer.start()

    def stop(self):
        if not self.stopping.is_set():
            events.audit("APP_STOPPED", "engine", "engine")
        self.stopping.set()
        if self._on_incident in monitor.LISTENERS:
            monitor.LISTENERS.remove(self._on_incident)
        if self.scans:
            self.scans.stop()
        if self.worker:
            self.worker.stop()
            self.worker.join(timeout=3)
        if self.pipe:
            self.pipe.stop()
        if web is not None:
            web.stop()

    def _emit(self, kind, *data):
        for fn in list(self.listeners):
            fn(kind, *data)

    def recent_messages(self, minutes=10):
        """For the web page: the newest first."""
        return [{"text": text, "error": error} for when, text, error in reversed(self.messages) if time.time() - when < minutes * 60]

    def _alert(self, text, seconds=12, error=True):
        self.messages.append((time.time(), text, error))
        self._emit("alert", text, seconds, error)

    # ---- settings
    def save_settings(self, cfg, who=None):
        """Raises OSError when it cannot be written."""
        changed = {k: ("(hidden)" if k in settings.SECRETS else v) for k, v in cfg.items() if self.cfg.get(k) != v}
        new_page = any(cfg[k] != self.cfg.get(k) for k in ("web_https", "web_port", "web_bind"))
        settings.save(cfg)                      # first the disk: when that fails, nothing has changed
        self.cfg = dict(cfg)
        if new_page:
            self.restart_web()
        if changed:
            events.audit("SETTINGS_CHANGED", *_by(who), changed=changed)

    # ---- the tamper-evident log (security task NM-SEC-04)
    def check_integrity(self):
        """Checks the journal and the incident files. Opens a High incident when something was changed.
        Returns the problems ([] = fine)."""
        with monitor.FILE_LOCK:                        # no incident is written while the files are compared
            problems = events.run_check(monitor.get_all_incidents, monitor.now())
        if problems:
            monitor.create_incident("Network Monitor", "127.0.0.1", monitor.now(),
                                    f"{len(problems)} problem(s) in the incident files or the log. First: {problems[0]}",
                                    INTEGRITY_TYPE, "High", found_by="Check")
        self.events.put(("integrity",))
        return problems

    def accept_integrity(self, problems, who=None):
        """An admin checked the differences and accepts the incident files as they are now."""
        actor = who or events.desktop_actor()
        with monitor.FILE_LOCK:
            events.accept_current(monitor.get_all_incidents, *_by(who), problems)
        monitor.resolve_incident("Network Monitor", monitor.now(), f"Accepted as correct by {actor}.", INTEGRITY_TYPE)
        return self.check_integrity()

    def _integrity_loop(self):
        if self.stopping.wait(5):                      # let the window open first
            return
        while True:
            try:
                self.check_integrity()
            except Exception as e:                     # a broken check must never stop the monitor
                self.events.put(("alert", f"The log integrity check failed: {e}"))
            if self.stopping.wait(INTEGRITY_EVERY):
                return

    # ---- the events from the worker, the scanner, the web page and the incident file
    def _on_incident(self, event, row):            # any thread
        self.changes.put((event, row))
        self.mailer.incident(event, row)
        self.telegram.incident(event, row)

    def notify(self, text):
        """An alert that is not an incident, by email and Telegram (each only when it is on)."""
        self.mailer.notify(text)
        self.telegram.notify(text)

    def alive(self):
        """Does monitoring really work? A pause that somebody chose is no failure."""
        now = time.monotonic()
        return bool(self.worker and self.worker.is_alive() and self.pumped_at is not None and now - self.pumped_at < ALIVE_WITHIN
                    and (self.paused or self.round_at is not None and now - self.round_at < ALIVE_WITHIN))

    def pump(self, limit=500):
        """Handles what happened since the last call. Call it often (the window does it every 120 ms)."""
        self.main_thread, self.pumped_at = threading.get_ident(), time.monotonic()
        try:
            for _ in range(limit):
                self._handle(self.events.get_nowait())
        except queue.Empty:
            pass
        self._run_calls()
        new = []
        try:
            while True:
                new.append(self.changes.get_nowait())
        except queue.Empty:
            pass
        if new:
            self._emit("new", new)

    def _handle(self, ev):
        kind = ev[0]
        if kind == "devices":
            changed = []
            with shared.LOCK:
                for snap in ev[1]:
                    old = self.snaps.get(snap["name"])
                    self.snaps[snap["name"]] = snap
                    shared.STATE["snaps"][snap["name"]] = snap
                    changed.append(snap["name"])
                    before = old["status"] if old and old.get("ip") == snap["ip"] else "not_checked"
                    if snap["status"] != before and snap["status"] != "not_checked":
                        self._emit("status", snap["name"], snap["ip"], before, snap["status"])
            self._emit("rows", changed)
        elif kind == "incidents":
            self.reports = ev[1]
            with shared.LOCK:
                shared.STATE["reports"] = ev[1]
            self.open_map = {}
            for r in self.reports:
                if r["status"] == "Open":
                    self.open_map.setdefault(r["device_name"], []).append(r)
            self._emit("incidents")
            self._emit("rows", [n for n, _ in self.devices])
        elif kind == "checking":
            self.checking = True
        elif kind == "round":
            self.checking = False
            self.last_round, self.round_at = ev[2], time.monotonic()
            if self.ids_retry:
                self._save_ids(*self.ids_retry)
        elif kind == "next":
            self.deadline = ev[1]
        elif kind == "alert":
            self._alert(ev[1])
        elif kind == "scan_start":
            self.busy[ev[1]] = ev[2]
            with shared.LOCK:
                shared.STATE["busy"][ev[1]] = ev[2]
            self._emit("rows", [ev[1]])
            self._emit("scan", ev[1])
        elif kind == "scan_done":
            self._scan_done(ev[1], ev[2])
        elif kind == "moved":
            self._moved(*ev[1:])
        elif kind == "integrity":
            self._emit("integrity")

    def _scan_done(self, name, result):
        running = self.scans.status().get(name) if self.scans else None      # another scan of it may have started already
        with shared.LOCK:
            for busy in (self.busy, shared.STATE["busy"]):
                busy.pop(name, None)
                if running:
                    busy[name] = running
        if result.get("error"):
            self._alert(result["error"])
        elif result.get("problem"):
            self._alert(f"{name}: {result['problem']}")
        if "Device changed (MAC)" in result.get("opened", []):
            self._alert(f"{name}: a different device now answers at {result['ip']} (its MAC address changed). "
                        "See the incident list.", 30)
        if self.worker:
            self.worker.send("refresh")
        self._emit("rows", [name])
        self._emit("scan", name)
        if result.get("scan_type") == DEEP and name in self.deep_running:
            self.deep_running.discard(name)
            if not self.deep_running:
                self._alert("Deep scan finished. Open a device to see what was found.", 12, error=False)
            else:
                self._alert(f"Deep scan: {name} done, {plural(len(self.deep_running), 'device')} to go.", 8, error=False)

    def do(self, fn, wait=15):
        """Runs fn() on the thread that calls pump() and returns its result: changes never run at the same time."""
        if self.main_thread in (None, threading.get_ident()):
            return fn()
        call = {"fn": fn, "done": threading.Event(), "lock": threading.Lock(), "state": "waiting"}
        self.calls.put(call)
        if not call["done"].wait(wait):
            with call["lock"]:
                if call["state"] == "waiting":
                    call["state"] = "given up"         # so it is not done later, when nobody expects it any more
                    raise OSError("The engine is busy, so nothing was changed. Try again.")
            call["done"].wait()
        if "error" in call:
            raise call["error"]
        return call["result"]

    def _run_calls(self):
        while True:
            try:
                call = self.calls.get_nowait()
            except queue.Empty:
                return
            with call["lock"]:
                if call["state"] != "waiting":
                    continue
                call["state"] = "running"
            try:
                call["result"] = call["fn"]()
            except Exception as e:                     # for the one who asked, not for the engine
                call["error"] = e
            call["done"].set()

    # ---- controls
    def set_paused(self, paused, who=None):
        if paused != self.paused:
            events.audit("MONITORING_PAUSED" if paused else "MONITORING_RESUMED", *_by(who))
        self.paused = paused
        if self.worker:
            self.worker.send("pause" if paused else "resume")
        if self.scans:
            self.scans.pause(paused)

    def check_now(self):
        if self.worker:
            self.worker.send("check_now")

    def save_devices(self, devices, who=None):
        """Saves a new device list. Returns a problem as text, or None."""
        old = dict(self.devices)
        try:
            write_devices(devices)
        except OSError as e:
            return f"The device list was not saved. {e}"
        self._save_ids(device_ids.sync, list(devices))     # a new IP address starts with a new baseline
        new = dict(devices)
        events.audit("DEVICES_SAVED", *_by(who),
                     added=sorted(set(new) - set(old)), removed=sorted(set(old) - set(new)),
                     changed={n: f"{old[n]} -> {ip}" for n, ip in new.items() if n in old and old[n] != ip})
        changed = [n for n, ip in devices if old.get(n) != ip]
        self.devices = list(devices)
        self.snaps = {n: s for n, s in self.snaps.items() if n in new and s["ip"] == new[n]}
        with shared.LOCK:
            shared.STATE["devices"] = list(devices)
            shared.STATE["snaps"] = dict(self.snaps)
            scans = {}
            for n, entry in shared.STATE["scans"].items():
                if n in new and entry:
                    kept = {k: (r if r and r["ip"] == new[n] else None) for k, r in entry.items()}
                    if any(kept.values()):
                        scans[n] = kept
            shared.STATE["scans"] = scans
            for n in list(shared.STATE["moves"]):
                if n not in new or shared.STATE["moves"][n]["old_ip"] != new[n]:
                    shared.STATE["moves"].pop(n)
        if self.worker:
            self.worker.send("devices", list(devices))
        if self.scans:
            self.scans.set_devices(devices, scan_now=changed)
        self._emit("devices")
        self._emit("moves")
        extra = " New devices get a quick scan straight away." if changed and self.has_consent() else ""
        self._alert(f"Saved {plural(len(devices), 'device')}. Checking them now.{extra}", 6, error=False)
        return None

    def edit_device(self, name, new_name, new_ip, kind, who=None):
        """Changes one device, or adds one when name is empty. kind = see kinds.py, "" = the guess. Returns a problem or None."""
        if kind and kind not in kinds.KINDS:
            return "Choose what it is from the list."
        if name and name not in dict(self.devices):
            return f"There is no device called {name} any more."
        new = [(new_name, new_ip) if n == name else (n, ip) for n, ip in self.devices] + ([] if name else [(new_name, new_ip)])
        new, problem = shared.validate_devices(new)
        if not problem and new != self.devices:
            problem = self.save_devices(new, who)
        if problem:
            return problem
        if kind != kinds.chosen().get(name, ""):
            events.audit("DEVICE_KIND_CHANGED", *_by(who), target=new_name.strip(), kind=kind or "(from the scan)")
        kinds.choose(new_name.strip(), kind, old_name=name)
        return None

    def remove_device(self, name, who=None):
        """Returns a problem or None."""
        left = [(n, ip) for n, ip in self.devices if n != name]
        if len(left) == len(self.devices):
            return f"There is no device called {name} any more."
        return self.save_devices(left, who)

    def upload_devices(self, path, name=None, who=None):
        """Replaces the device list with a checked CSV file. Returns (problems, backup_path)."""
        devices, problems = devices_io.read_upload(path)
        name, digest = name or os.path.basename(path), devices_io.file_sha256(path)
        if problems:
            events.audit("DEVICES_UPLOAD_REJECTED", *_by(who), result="refused",
                         file=name, sha256=digest, first_problem=problems[0])
            return problems, None
        try:
            saved = devices_io.backup()
        except OSError as e:
            return [f"The current list could not be backed up ({e}), so nothing was changed."], None
        problem = self.save_devices(devices, who)
        if problem:
            return [problem], saved
        events.audit("DEVICES_UPLOADED", *_by(who), file=name, sha256=digest,
                     devices=len(devices), backup=os.path.basename(saved) if saved else "")
        monitor.log_text(f"{monitor.now()} | DEVICES    | uploaded {name}: {plural(len(devices), 'device')} (list replaced)")
        return [], saved

    def empty_devices(self, who=None):
        """Removes every device. Returns (problem, backup_path)."""
        try:
            saved = devices_io.backup()
        except OSError as e:
            return f"The current list could not be backed up ({e}), so nothing was changed.", None
        count = len(self.devices)
        problem = self.save_devices([], who)
        if problem:
            return problem, saved
        events.audit("DEVICES_EMPTIED", *_by(who), removed_count=count,
                     backup=os.path.basename(saved) if saved else "")
        monitor.log_text(f"{monitor.now()} | DEVICES    | device list emptied ({plural(count, 'device')} removed)")
        self._alert("The device list is empty. Nothing is being monitored until you add devices.", 8, error=False)
        return None, saved

    # ---- scanning
    def has_consent(self):
        return os.path.exists(CONSENT_FILE)

    def give_consent(self, how="the desktop window", who=None):
        events.audit("SCAN_CONSENT_ACCEPTED", *_by(who), how=how)
        try:
            with open(CONSENT_FILE, "w", encoding="utf-8") as f:
                f.write(f"Scanning confirmed on {monitor.now()} ({how})")
        except OSError:
            pass

    def deep_scan(self, names, who=None):
        """Deep scans these devices (scanning must be allowed first). Returns how many started or were queued."""
        if not names or not self.has_consent() or not self.scans:
            return 0
        started = self.scans.deep(names)
        events.audit("DEEP_SCAN_STARTED", *_by(who), targets=list(names))
        self.deep_running |= set(names)
        if started:
            self._alert(f"Deep scan started for {plural(started, 'device')}. Each result shows as soon as that device "
                        f"is done. A deep scan can take a few minutes per device.", 12, error=False)
        else:
            self._alert("Those devices are already being deep scanned.", 6, error=False)
        return started

    def check_again(self, name, kind, who=None):
        """Somebody fixed something and wants to know at once. kind = "Ping" or a scan type. Returns the time."""
        now = monitor.now()
        if kind == "Ping":
            self.check_now()
        elif self.scans:
            events.audit("SCAN_AGAIN", *_by(who), target=name, scan=kind)
            self.scans.again(name, kind)
        return now

    def accept_baseline(self, name, kind, who=None):
        try:
            ok = scanflow.accept_baseline(name, kind)
        except (PermissionError, OSError):
            self._alert("Could not save. Check the free disk space and try again.")
            return False
        if ok:
            events.audit("ACCEPT_AS_NORMAL", *_by(who), target=name, scan=kind)
            if self.worker:
                self.worker.send("refresh")
            self._alert(f"{name}: the latest {kind.lower()} scan is now treated as normal.", 6, error=False)
        return ok

    # ---- a device found at a new address
    def pending_moves(self):
        with shared.LOCK:
            return dict(shared.STATE["moves"])

    def _moved(self, name, old_ip, new_ip, mac):
        if dict(self.devices).get(name) != old_ip:
            return
        with shared.LOCK:
            shared.STATE["moves"][name] = {"old_ip": old_ip, "new_ip": new_ip, "mac": mac, "found_at": monitor.now()}
        self._emit("moves")
        self._alert(f"{name} may have moved to {new_ip}. Please confirm.", 20)
        self.notify(f"MOVED?  {name} stopped answering at {old_ip}, but the same network card (MAC {mac}) "
                    f"now answers at {new_ip}. Confirm or refuse it on the web page.")

    def answer_move(self, confirm, name, new_ip, who=None):
        who = who or events.desktop_actor()
        with shared.LOCK:
            pending = shared.STATE["moves"].get(name)
            if not pending or pending["new_ip"] != new_ip:
                return
            shared.STATE["moves"].pop(name)
        events.audit("MOVE_CONFIRMED" if confirm else "MOVE_REJECTED", *_by(who),
                     target=name, old_ip=pending["old_ip"], new_ip=new_ip, mac=pending["mac"])
        if not confirm:
            monitor.log_text(f"{monitor.now()} | {name:<10} | {pending['old_ip']:<15} | kept the old address "
                             f"(not moved to {new_ip}, decided by {who})")
            self._alert(f"{name} keeps its old address {pending['old_ip']}.", 6, error=False)
            self._emit("moves")
            return
        if any(ip == new_ip and n != name for n, ip in self.devices):
            self._alert(f"{new_ip} is already used by another device in the list. Nothing was changed.", 12)
            self._emit("moves")
            return
        devices = [(n, new_ip if n == name else ip) for n, ip in self.devices]
        try:
            write_devices(devices)
        except OSError:
            with shared.LOCK:
                shared.STATE["moves"][name] = pending
            self._alert("The device list could not be saved. Check the free disk space and try again.")
            return
        self._save_ids(device_ids.move, name, new_ip)
        self.devices = devices
        with shared.LOCK:
            shared.STATE["devices"] = list(devices)
            for r in (shared.STATE["scans"].get(name) or {}).values():
                if r:
                    r["ip"] = new_ip                  # same MAC, same device: keep its scans and baselines
        if name in self.snaps:
            self.snaps[name] = dict(self.snaps[name], ip=new_ip)
        if self.worker:
            self.worker.send("move", name, new_ip)
        if self.scans:
            self.scans.set_devices(devices, scan_now=[name])
        self._emit("devices")
        self._emit("moves")
        self._alert(f"{name} now uses {new_ip} (confirmed by {who}).", 8, error=False)
