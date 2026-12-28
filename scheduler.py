"""Quick scans on a staggered timetable, UDP scans once a day, Deep scans on demand.

Every device gets its own slot inside the 30 minutes, so 30 devices means about one Quick scan a minute
instead of all at once. A new device is scanned straight away and then joins its slot.
Scans only run after the one-time scan permission question was answered with Yes.
"""
import threading, time
from concurrent.futures import ThreadPoolExecutor

import scanflow, scanner, shared

QUICK, DEEP, UDP = scanner.QUICK, scanner.DEEP, scanner.UDP
QUICK_EVERY = 30 * 60          # seconds between two Quick scans of the same device
UDP_EVERY = 24 * 3600          # seconds between two UDP scans of the same device (they are slow)
UDP_RETRY = 3600               # when a device was switched off or the scan failed
UDP_PARALLEL = 2               # so that UDP scans never hold up the Quick scans
MIN_GAP = QUICK_EVERY // 2     # after an extra scan, skip a slot that comes sooner than this


def slot_offsets(names, period=QUICK_EVERY):
    """Spreads the devices evenly over the period: {name: seconds after the start of each period}."""
    n = len(names)
    return {name: (i * period / n if n else 0) for i, name in enumerate(names)}


def next_slot(offset, after, period=QUICK_EVERY):
    """The first moment later than `after` that falls on this offset inside the period."""
    t = after - (after % period) + offset
    while t <= after:
        t += period
    return t


class ScanScheduler(threading.Thread):
    def __init__(self, on_result, on_start=None, allowed=lambda: True, clock=time.time, workers=None):
        super().__init__(daemon=True)
        self.on_result, self.on_start, self.allowed, self.clock = on_result, on_start or (lambda n, k: None), allowed, clock
        self.devices = []                  # [(name, ip)]
        self.offset, self.due, self.last, self.udp_due = {}, {}, {}, {}
        self.busy = {}                     # name -> scan type running now
        self.after_this = {}               # name -> the scan type that waits for the running scan
        self.lock = threading.RLock()
        self.paused = False
        self.stop_flag = threading.Event()
        self.wake = threading.Event()
        self.pool = ThreadPoolExecutor(max_workers=workers or scanner.MAX_PARALLEL)

    # ---- called from the window
    def set_devices(self, devices, scan_now=()):
        """New device list. scan_now = names to Quick scan straight away (devices just added or given a new IP)."""
        with self.lock:
            self.devices = list(devices)
            names = [n for n, _ in self.devices]
            self.offset = slot_offsets(names)
            for gone in set(self.due) - set(names):
                self.due.pop(gone, None)
                self.last.pop(gone, None)
                self.udp_due.pop(gone, None)
            t = self.clock()
            for name in names:
                self.due[name] = next_slot(self.offset[name], max(t, self.last.get(name, 0) + MIN_GAP))
                self.udp_due.setdefault(name, t + self.offset[name])
            for name in scan_now:
                if name in self.offset:
                    self.due[name] = t                 # straight away, then its own slot
                    self.udp_due[name] = t + self.offset[name]
        self.wake.set()

    def note_last_scans(self):
        """At start-up: remember when each device last had a Quick scan, so a fresh one is not repeated."""
        with shared.LOCK:
            scans = {n: [r for r in (e or {}).values() if r] for n, e in shared.STATE["scans"].items()}
        with self.lock:
            for name, results in scans.items():
                for res in results:
                    try:
                        t = time.mktime(time.strptime(res["scan"]["scanned_at"], "%Y-%m-%d %H:%M:%S"))
                    except (ValueError, KeyError, TypeError):
                        continue
                    if res.get("scan_type") == UDP:
                        self.udp_due[name] = t + (UDP_EVERY if res["scan"].get("status") == "ok" else UDP_RETRY)
                        continue
                    self.last[name] = max(self.last.get(name, 0), t)
        self.set_devices(self.devices)

    def deep(self, names):
        """Deep scan these devices now (as many at a time as scanner.MAX_PARALLEL allows). Returns how many started or queued."""
        count = 0
        with self.lock:
            ips = dict(self.devices)
            for name in names:
                if name not in ips or self.busy.get(name) == DEEP or self.after_this.get(name) == DEEP:
                    continue
                if name in self.busy:
                    self.after_this[name] = DEEP       # starts when the running scan ends
                else:
                    self._start(name, ips[name], DEEP)
                count += 1
        return count

    def again(self, name, kind):
        """Scan this device once more now, because somebody changed something on it. A scan that runs already may have looked too
        early, so the new one then starts after it."""
        with self.lock:
            ip = dict(self.devices).get(name)
            if ip is None:
                return
            if name not in self.busy:
                self._start(name, ip, kind)
            elif self.after_this.get(name) != DEEP:
                self.after_this[name] = kind

    def pause(self, paused):
        self.paused = paused
        self.wake.set()

    def stop(self):
        self.stop_flag.set()
        self.wake.set()
        self.pool.shutdown(wait=False, cancel_futures=True)

    def status(self):
        """{name: 'Quick' or 'Deep'} for the scans running now."""
        with self.lock:
            return dict(self.busy)

    # ---- inside
    def _start(self, name, ip, kind):
        self.busy[name] = kind
        self.on_start(name, kind)
        try:
            self.pool.submit(self._job, name, ip, kind)
        except RuntimeError:                           # shutting down
            self.busy.pop(name, None)

    def _job(self, name, ip, kind):
        result = None
        try:
            result = scanflow.run_scan(name, ip, kind)
        except Exception as e:                         # never let one scan stop the timetable
            result = {"name": name, "ip": ip, "scan_type": kind, "error": f"A scan problem happened: {e}"}
        finally:
            with self.lock:
                self.busy.pop(name, None)
                still_here = (name, ip) in self.devices
                t = self.clock()
                if kind == UDP:
                    good = ((result or {}).get("scan") or {}).get("status") == "ok"
                    if name in self.udp_due and still_here:
                        self.udp_due[name] = t + (UDP_EVERY if good else UDP_RETRY)
                else:                                  # a Deep scan also covers the Quick ports, so the
                    self.last[name] = t                # next Quick scan waits for the device's next slot
                if name in self.offset and kind != UDP:
                    self.due[name] = next_slot(self.offset[name], t + MIN_GAP)
                    if not still_here:
                        self.due[name] = t             # it has a new IP address: scan that one straight away
                if not still_here:                     # removed or given a new IP while scanning
                    with shared.LOCK:
                        entry = shared.STATE["scans"].get(name)
                        if entry and entry.get(kind) is result:
                            entry[kind] = None
                then = self.after_this.pop(name, None)
                if then and still_here:
                    self._start(name, ip, then)
            self.wake.set()
        if still_here:
            self.on_result(name, result)

    def start_due(self, t):
        never = float("inf")
        with self.lock:
            for name, ip in list(self.devices):
                if name in self.busy:
                    continue
                if self.due.get(name, never) <= t:
                    self._start(name, ip, QUICK)
                elif self.udp_due.get(name, never) <= t and list(self.busy.values()).count(UDP) < UDP_PARALLEL:
                    self._start(name, ip, UDP)

    def run(self):
        while not self.stop_flag.is_set():
            self.wake.wait(timeout=2)
            self.wake.clear()
            if self.stop_flag.is_set():
                break
            if self.paused or not self.allowed():
                continue
            self.start_due(self.clock())
