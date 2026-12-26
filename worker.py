"""The background worker: pings every device, writes the status logs and incidents, archives old incidents,
writes the hourly summary and looks for a device that moved to a new IP address.
It never touches the window. It reports through the events queue (see service.py)."""
import ipaddress, queue, threading, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import discovery, monitor, scanflow


class MonitorWorker(threading.Thread):
    """Does all pinging and all file writing, so the window never freezes.
    The window talks to it with send() and reads its answers from the events queue."""

    def __init__(self, devices, events):
        super().__init__(daemon=True)
        self.devices = list(devices)
        self.events = events
        self.cmds = queue.Queue()
        self.wake = threading.Event()
        self.stop_flag = threading.Event()
        self.paused = False
        self.round_no = 0
        self.states = {}
        self.sent_version = None
        self.swept = set()                     # devices already looked for (once per outage)
        self.sweep_lock = threading.Lock()
        self.hour = datetime.now().strftime("%Y%m%d%H")
        self.day = datetime.now().strftime("%Y%m%d")

    # ---- called from the window
    def send(self, *cmd):
        self.cmds.put(cmd)
        self.wake.set()

    def stop(self):
        self.stop_flag.set()
        self.wake.set()

    # ---- helpers
    def _alert(self, text):
        self.events.put(("alert", text))

    def _fresh(self, name):
        try:
            incident = monitor.get_open_incident(name)
        except OSError:                        # the file cannot be read now; the first check fills this in
            incident = None
        return {"status": "not_checked", "time": "never", "prev_status": None, "prev_time": None, "incident": incident}

    def _save_waiting(self):
        """Writes incidents that could not be saved earlier (incident_reports.csv was open in Excel)."""
        try:
            monitor.flush_pending()
        except OSError:
            pass                               # still not possible: tried again next round

    def _snapshot(self, name, ip):
        return dict(self.states[name], name=name, ip=ip)

    def _emit_all(self):
        self.events.put(("devices", [self._snapshot(n, ip) for n, ip in self.devices if n in self.states]))

    def _push_incidents(self, force=False):
        """Sends the incident list to the window only when it changed."""
        try:
            with monitor.FILE_LOCK:
                v = monitor.current_version()
                if v == self.sent_version and not force:
                    return
                rows = monitor.get_incident_reports()
            self.sent_version = v
            self.events.put(("incidents", rows))
        except (PermissionError, OSError):
            self._alert("Cannot read incident_reports.csv. Close it in Excel.")

    def _flush_alerts(self):
        while monitor.ALERTS:
            self._alert(monitor.ALERTS.pop(0))

    # ---- device list changes
    def _set_devices(self, new_devices):
        old = dict(self.devices)
        new = dict(new_devices)
        for name, ip in old.items():
            if name not in new or new[name] != ip:
                try:
                    monitor.resolve_incident(name, monitor.now(),
                                             "Closed because the device was changed or removed", incident_type=None)
                except OSError:
                    self._alert(f"Could not close the incidents of {name}. Check the free disk space.")
                self.states.pop(name, None)
                self.swept.discard(name)
        for name, ip in new_devices:
            if name not in self.states:
                self.states[name] = self._fresh(name)
        self.devices = list(new_devices)
        self._emit_all()
        self._push_incidents()
        self._flush_alerts()

    def _move(self, name, new_ip):
        """An admin confirmed that this device now uses new_ip. Its incidents and history stay."""
        old = dict(self.devices).get(name)
        if old is None:
            return
        self.devices = [(n, new_ip if n == name else ip) for n, ip in self.devices]
        self.swept.discard(name)
        monitor.log_text(f"{monitor.now()} | {name:<10} | {old:<15} | moved to {new_ip} (confirmed by an admin)")
        self._emit_all()

    def _drain(self):
        force = False
        while True:
            try:
                cmd = self.cmds.get_nowait()
            except queue.Empty:
                break
            kind = cmd[0]
            if kind == "pause":
                self.paused = True
            elif kind == "resume":
                self.paused = False
            elif kind == "check_now":
                force = True
            elif kind == "devices":
                self._set_devices(cmd[1])
                force = True
            elif kind == "move":
                self._move(cmd[1], cmd[2])
                force = True
            elif kind == "refresh":
                self._push_incidents()
                self._flush_alerts()
        return force

    # ---- one round of checks
    def _round(self):
        self._save_waiting()
        devices = list(self.devices)
        if not devices:
            self.events.put(("round", self.round_no, monitor.now()))
            return
        self.events.put(("checking",))
        self.round_no += 1

        def probe(device):
            return monitor.check(device[1]), monitor.now()

        with ThreadPoolExecutor(max_workers=min(len(devices), 20)) as pool:
            results = list(pool.map(probe, devices))

        snaps, went_quiet = [], []
        for (name, ip), (result, ts) in zip(devices, results):
            st = self.states.get(name)
            if st is None:
                continue
            before = st["status"]
            if before != "not_checked":
                st["prev_status"], st["prev_time"] = before, st["time"]
            st["status"], st["time"] = result, ts
            monitor.log_change(name, ip, before, result, ts)
            before_rules = st.pop("retry", before)
            try:
                st["incident"] = monitor.apply_incident_rules(name, ip, before_rules, result, ts)
            except OSError:                    # not even the journal could be written: try again next round
                st["retry"] = before_rules
                self._alert("Could not record an incident. It will be tried again. Check the free disk space.")
            if result == "reachable":
                self.swept.discard(name)
            elif before != "no_response" and name not in self.swept:
                self.swept.add(name)
                went_quiet.append((name, ip))
            snaps.append(self._snapshot(name, ip))

        self.events.put(("devices", snaps))
        self._push_incidents()
        self._housekeeping()
        self._flush_alerts()
        self.events.put(("round", self.round_no, monitor.now()))
        if went_quiet:
            threading.Thread(target=self._sweep, args=(went_quiet,), daemon=True).start()

    def _housekeeping(self):
        hour = datetime.now().strftime("%Y%m%d%H")
        if hour != self.hour:
            self.hour = hour
            monitor.log_summary([(n, ip, self.states[n]["status"]) for n, ip in self.devices if n in self.states])
        day = datetime.now().strftime("%Y%m%d")
        if day != self.day:
            self.day = day
            try:
                monitor.archive_old()
            except (PermissionError, OSError):
                self._alert("Could not archive old incidents. Close incident_reports.csv in Excel.")

    def _sweep(self, devices):
        """A device stopped answering. Look once for its MAC address on its /24 (one sweep per network).
        If it answers at another address, ask an admin. The address is never changed here."""
        if not self.sweep_lock.acquire(blocking=False):
            return                                         # one sweep at a time is enough
        try:
            by_net = {}
            for name, ip in devices:
                mac = scanflow.known_mac(name)
                if not mac:
                    continue                               # never scanned, so its MAC is not known
                if not discovery.on_local_network(ip):
                    monitor.log_text(f"{monitor.now()} | {name:<10} | {ip:<15} | not on this PC's network, "
                                     "so the app cannot look for it at another address")
                    continue
                net = str(ipaddress.ip_network(ip + "/24", strict=False))
                by_net.setdefault(net, []).append((name, ip, mac))
            for net, items in by_net.items():
                seen = discovery.sweep_subnet(items[0][1])
                for name, ip, mac in items:
                    hits = discovery.moved_to(ip, mac, seen)
                    if hits:
                        monitor.log_text(f"{monitor.now()} | {name:<10} | {ip:<15} | same MAC ({mac}) now answers at "
                                         f"{hits[0]}. Waiting for an admin to confirm.")
                        self.events.put(("moved", name, ip, hits[0], mac))
                    else:
                        monitor.log_text(f"{monitor.now()} | {name:<10} | {ip:<15} | looked for its MAC on {net}: "
                                         "not found at another address")
        except Exception as e:
            self._alert(f"Looking for a moved device failed: {e}")
        finally:
            self.sweep_lock.release()

    def run(self):
        try:
            try:
                monitor.archive_old()
            except (PermissionError, OSError):
                self._alert("Could not archive old incidents. Close incident_reports.csv in Excel.")
            monitor.start_logs()
            for name, ip in self.devices:
                self.states[name] = self._fresh(name)
            self._emit_all()
            self._push_incidents(force=True)
            self._flush_alerts()

            next_round = time.time()
            while not self.stop_flag.is_set():
                force = self._drain()
                if self.stop_flag.is_set():
                    break
                if self.paused and not force:
                    self.wake.wait()
                    self.wake.clear()
                    continue
                if force or time.time() >= next_round:
                    started = time.time()
                    self._round()
                    next_round = started + monitor.INTERVAL
                    self.events.put(("next", next_round))
                self.wake.wait(timeout=max(0.05, next_round - time.time()))
                self.wake.clear()
        finally:
            self._save_waiting()
            monitor.log_text(f"=== Monitor stopped {monitor.now()} ===")
