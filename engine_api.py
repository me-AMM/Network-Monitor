"""The only door from the web page to the engine: a fixed list of functions (every method marked with @allow).

The web page runs in its own process, as a Windows account that may read nothing of the data. It sends a request as plain JSON:
    {"do": "save_devices", "args": {...}, "token": "...", "ip": "192.168.1.20", "secure": true, "auto": false}
and gets one of these back:
    {"ok": ...}      {"error": "text for the user"}      {"refused": "login" / "idle" / "admin" / "https" / "setup"}

The engine checks the password and the code itself, and it checks the token again on EVERY request. So someone who breaks into the
web page process cannot read the database, the journal or a password hash, and cannot sign in without the password. What they could
still do is misuse the session of an admin who is signed in at that moment: "ip" and "secure" are only what the web page says."""
import csv, hashlib, hmac, io, json, os, secrets, sys, threading, time

import csv_safe, events, local_mail, monitor, rules, scanflow, settings, shared, users

ADMIN_IDLE = 15 * 60           # an admin session ends after 15 minutes without a click
SESSION = 8 * 3600             # every session ends after 8 hours
CODE_SECONDS = 5 * 60          # a sign-in code works this long, once
CODE_TRIES = 5                 # wrong codes for one code before it is thrown away
LOOPBACK = ("127.0.0.1", "::1")
ACTION_LOG = os.path.join(monitor.DATA_DIR, "admin_actions.log")
FUNCTIONS = {}                 # name -> (function, role)


class Refused(Exception):
    """This request is not allowed. The text is the reason, one word."""


class Problem(Exception):
    """The text is for the user."""


def allow(role=None):
    """Puts a function on the list. role = who may call it: None (everybody, before signing in), "viewer" or "admin"."""
    def mark(fn):
        FUNCTIONS[fn.__name__] = (fn, role)
        return fn
    return mark


class Caller:
    """Who asks. Made new for every request."""
    def __init__(self, request):
        self.ip = str(request.get("ip", "?"))[:45]
        self.https = request.get("secure") is True
        self.secure = self.https or self.ip in LOOPBACK        # a request from this PC never crosses the network
        self.auto = request.get("auto") is True                 # the page refreshed itself: not a click
        self.token = str(request.get("token") or "")
        self.user = self.role = None

    who = property(lambda self: f"web:{self.user or '?'}")
    source = property(lambda self: f"web {self.ip}")


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Api:
    def __init__(self):
        self.svc = None                   # the engine (service.Service)
        self.login_code = True            # admins need the one-time code (Settings)
        self.code_gap = 30                # at most one new code per user every 30 seconds
        self.lock = threading.RLock()
        self.sessions = {}                # digest of the token -> {user, role, ver, last, ends}
        self.fails = {}                   # ip -> [failed attempts, locked until]
        self.codes = {}                   # id -> {user, ver, hash, ip, expires, tries}
        self.last_sent = {}               # user -> time of the newest code
        self.key = secrets.token_bytes(32)

    # ---- every request comes in here
    def call(self, request):
        name = request.get("do") if isinstance(request, dict) else None
        try:
            fn, role = FUNCTIONS.get(name) if isinstance(name, str) and name in FUNCTIONS else (None, None)
            args = (request.get("args") or {}) if fn else None
            if not isinstance(args, dict):
                return {"error": "The web page asked for something that does not exist."}
            caller = Caller(request)
            self._recognise(caller)
            if role:
                self._require(caller, role)
            return {"ok": fn(self, caller, **args)}
        except Refused as e:
            return {"refused": str(e)}
        except Problem as e:
            return {"error": str(e)}
        except OSError as e:
            return {"error": f"The engine could not read or save its data. {e}"}
        except Exception as e:                         # wrong arguments, or a bug: this request fails, the engine goes on
            monitor.log_text(f"{monitor.now()} | web page   | the request {name!r} failed: {type(e).__name__}: {e}")
            return {"error": "The engine could not do this. The reason is in monitor_log.txt."}

    def _recognise(self, caller):
        """Fills in the user from the token. Ends sessions that are too old, idle, or from before a password change."""
        if not caller.token:
            return
        with self.lock:
            s = self.sessions.get(_digest(caller.token))
            if s is None:
                return
            now, user = time.time(), users.load().get(s["user"])
            idle = s["role"] == "admin" and now - s["last"] > ADMIN_IDLE
            if idle or now > s["ends"] or user is None or user["ver"] != s["ver"] or user["role"] != s["role"]:
                self.sessions.pop(_digest(caller.token))
                if idle:
                    events.audit("SESSION_TIMEOUT", f"web:{s['user']}", caller.source)
                    raise Refused("idle")
                return
            if not caller.auto:
                s["last"] = now
            caller.user, caller.role = s["user"], s["role"]

    def _require(self, caller, role):
        if not users.has_admin():
            raise Refused("setup")
        if caller.role is None:
            raise Refused("login")
        if role == "admin" and caller.role != "admin":
            raise Refused("admin")
        if role == "admin" and not caller.secure:
            raise Refused("https")

    def _on_main(self, fn, *args, **kw):
        """Changes run on the engine's own thread, one after another."""
        if self.svc is None:
            raise Problem("The engine is not ready yet. Try again in a moment.")
        return self.svc.do(lambda: fn(*args, **kw))

    def _log(self, caller, text):
        try:
            with open(ACTION_LOG, "a", encoding="utf-8") as f:
                f.write(f"{monitor.now()} | {caller.user or '?'} | {caller.ip} | {text}\n")
        except OSError:
            pass

    # ---- before signing in
    @allow()
    def hello(self, caller):
        """What every page needs: who is signed in, and is there an admin yet."""
        return {"user": caller.user, "role": caller.role, "has_admin": users.has_admin(), "login_code": self.login_code}

    @allow()
    def web_settings(self, caller):
        """Port, HTTPS and address for the web page process (web_service.py)."""
        cfg = self.svc.cfg if self.svc else settings.load()
        return {k: cfg[k] for k in ("web_port", "web_https", "web_bind")}

    @allow()
    def setup(self, caller, pw):
        """The first admin password: only once, and only from this PC."""
        with self.lock:
            if users.has_admin() or caller.ip not in LOOPBACK:
                raise Refused("login")
            self.first_admin(pw, "web:setup", caller.source)

    def first_admin(self, pw, who, source):
        """Also for the window (gui.py), which is not on the list for the web page."""
        with self.lock:
            if users.has_admin():
                raise Problem("There is an admin password already.")
            self._good_password(pw)
            users.save("admin", pw, "admin")
        events.audit("USER_ADDED", who or events.desktop_actor(), source, target="admin", role="admin")

    @staticmethod
    def _good_password(pw):
        if not isinstance(pw, str) or len(pw) < users.MIN_PASSWORD:
            raise Problem(f"Use at least {users.MIN_PASSWORD} characters.")

    def _locked_out(self, caller):
        if self.fails.get(caller.ip, [0, 0])[1] > time.time():
            raise Problem("Too many attempts. Try again in a few minutes.")

    def _failed(self, caller):
        """Counts a wrong password or code. True when this address must wait now."""
        with self.lock:
            fails = self.fails.get(caller.ip, [0, 0])
            fails[0] += 1
            locked = fails[0] >= 5
            self.fails[caller.ip] = [0, time.time() + 300] if locked else fails
            return locked

    @allow()
    def login(self, caller, user, pw):
        """Returns {"token"} or, for an admin, {"code": id of the second step}."""
        self._locked_out(caller)
        found = users.check(user, pw)
        if not found:
            # a password typed into the user name box must never reach the log
            name = user if user in users.load() else "unknown user"
            events.audit("LOGIN_LOCKED" if self._failed(caller) else "LOGIN_FAILED", f"web:{name}", caller.source, result="fail")
            raise Problem("Wrong user name or password.")
        if found["role"] == "admin" and not caller.secure:
            self.fails.pop(caller.ip, None)
            events.audit("LOGIN_REFUSED", f"web:{user}", caller.source, result="refused", reason="admin sign-in over plain HTTP")
            raise Problem("Admin sign-in needs HTTPS. Use the https:// address, or sign in on the monitoring PC itself. "
                          "If you typed the admin password on this page, change it.")
        if found["role"] == "admin" and self.login_code:
            return self._send_code(caller, user, found)
        self.fails.pop(caller.ip, None)
        return self._signed_in(caller, user, found, "none")

    def _signed_in(self, caller, name, user, second_factor):
        token, now = secrets.token_urlsafe(32), time.time()
        with self.lock:
            self.sessions = {k: s for k, s in self.sessions.items() if s["ends"] > now}
            self.sessions[_digest(token)] = {"user": name, "role": user["role"], "ver": user["ver"], "last": now, "ends": now + SESSION}
        caller.user = name
        if user["role"] == "admin":
            self._log(caller, "logged in")
        events.audit("LOGIN_SUCCESS", f"web:{name}", caller.source, role=user["role"], https=caller.https, second_factor=second_factor)
        return {"token": token}

    @allow()
    def logout(self, caller):
        with self.lock:
            if self.sessions.pop(_digest(caller.token), None):
                events.audit("LOGOUT", caller.who, caller.source)

    # ---- the one-time sign-in code for admins, sent to the local mailbox
    def _code_hash(self, code):
        return hmac.new(self.key, code.encode(), hashlib.sha256).hexdigest()

    def _send_code(self, caller, name, user):
        """A new 6-digit code for this admin and this address. Every older code of this user stops working."""
        def refuse(problem):
            events.audit("LOGIN_REFUSED", f"web:{name}", caller.source, result="refused", reason=f"sign-in code not sent: {problem}")
            raise Problem(f"Admin sign-in needs a one-time code, but it could not be sent: {problem}. "
                          "The local mailbox must be on.")
        if not local_mail.running():
            refuse(local_mail.STATE["error"] or "the local mailbox is not running")
        now, code, cid = time.time(), f"{secrets.randbelow(10 ** 6):06d}", secrets.token_urlsafe(16)
        with self.lock:
            too_soon = now - self.last_sent.get(name, 0) < self.code_gap
            if not too_soon:
                self.codes = {k: c for k, c in self.codes.items() if c["user"] != name and c["expires"] > now}
                self.codes[cid] = {"user": name, "ver": user["ver"], "hash": self._code_hash(code), "ip": caller.ip,
                                   "expires": now + CODE_SECONDS, "tries": 0}
                self.last_sent[name] = now
        if too_soon:
            refuse(f"a code was sent less than {self.code_gap} seconds ago, wait a moment")
        problem = local_mail.deliver(
            "[Network Monitor] Sign-in code for the web page",
            f"Sign-in code: {code}\n\n"
            f"Someone typed the right password for \"{name}\" on the Network Monitor web page, from {caller.ip}, at {monitor.now()}.\n"
            f"The code works once, for {CODE_SECONDS // 60} minutes, and only in that browser.\n\n"
            f"If this was not you, someone knows the {name} password: change it now (web page > Passwords, or "
            f"python app.py --set-password {name}).\n")
        if problem:
            self.codes.pop(cid, None)
            refuse(problem)
        events.audit("LOGIN_CODE_SENT", f"web:{name}", caller.source, to="local mailbox")
        mail_web = sys.modules.get("mail_web")
        return {"code": cid, "minutes": CODE_SECONDS // 60, "mailbox_port": mail_web.STATE["port"] if mail_web else None}

    @allow()
    def login_code_step(self, caller, cid, code):
        """Returns {"token"}, {"again": text} or {"over": "expired" / "locked" / "changed"}."""
        with self.lock:
            c = self.codes.get(cid)
            if c is None:
                return {"over": "expired"}
            if c["ip"] != caller.ip or c["expires"] < time.time() or not caller.secure:
                self.codes.pop(cid)
                events.audit("LOGIN_CODE_EXPIRED", f"web:{c['user']}", caller.source, result="fail")
                return {"over": "expired"}
            self._locked_out(caller)
            if not hmac.compare_digest(self._code_hash("".join(code.split())), c["hash"]):
                c["tries"] += 1
                locked = self._failed(caller) or c["tries"] >= CODE_TRIES
                events.audit("LOGIN_CODE_LOCKED" if locked else "LOGIN_CODE_FAILED", f"web:{c['user']}", caller.source, result="fail")
                if locked:
                    self.codes.pop(cid)
                    return {"over": "locked"}
                return {"again": "Wrong code."}
            self.codes.pop(cid)
            self.fails.pop(caller.ip, None)
            user = users.load().get(c["user"])
            if user is None or user["ver"] != c["ver"] or user["role"] != "admin":
                return {"over": "changed"}
            return self._signed_in(caller, c["user"], user, "one-time code from the local mailbox")

    @allow()
    def login_cancel(self, caller, cid):
        with self.lock:
            if cid in self.codes and self.codes[cid]["ip"] == caller.ip:
                self.codes.pop(cid)

    # ---- what the pages show
    @allow("viewer")
    def overview(self, caller):
        """The device table. A viewer gets only the name, the status and the time."""
        with shared.LOCK:
            devices, snaps = list(shared.STATE["devices"]), dict(shared.STATE["snaps"])
            reports = list(shared.STATE["reports"])
            scans, busy = {n: dict(e or {}) for n, e in shared.STATE["scans"].items()}, dict(shared.STATE["busy"])
            moves = [dict(m, name=n) for n, m in sorted(shared.STATE["moves"].items())]
        rows = [{"name": n, "ip": ip, "status": snaps.get(n, {}).get("status", "not_checked"),
                 "time": snaps.get(n, {}).get("time", "never")} for n, ip in devices]
        if caller.role != "admin" or not caller.secure:
            return {"rows": [{k: r[k] for k in ("name", "status", "time")} for r in rows], "moves": []}
        since = {}
        for r in reports:
            if r["status"] == "Open":
                since.setdefault(r["device_name"], r["detected_at"])
        for row in rows:
            entry = scans.get(row["name"])
            sc = scanflow.shown(entry)
            row.update(type=sc["device_type"] if sc else "", risk=scanflow.device_risk(entry), since=since.get(row["name"], ""),
                       scan=f"Scanning ({busy[row['name']]})" if busy.get(row["name"]) else
                       f"{sc['scan_type']}, {shared.age_text(sc['scan']['scanned_at'])}" if sc else "")
        return {"rows": rows, "moves": moves}

    @allow("admin")
    def incidents(self, caller):
        with shared.LOCK:
            return {"rows": list(shared.STATE["reports"]), "days": monitor.ARCHIVE_AFTER_DAYS}

    @allow("admin")
    def scan_results(self, caller):
        """{device name: {"shown", "other", "udp"}}: the newest scan, the older one of the other kind, and the UDP scan."""
        with shared.LOCK:
            scans = {n: dict(e or {}) for n, e in shared.STATE["scans"].items()}
        out = {}
        for name, entry in scans.items():
            s = scanflow.shown(entry)
            out[name] = {"shown": s, "other": entry.get("Deep" if s["scan_type"] == "Quick" else "Quick") if s else None,
                         "udp": entry.get("UDP")}
        return {"scans": out, "covered": rules.count()}

    @allow("admin")
    def export_incidents(self, caller):
        """All incidents, archived ones too, as the text of a CSV file."""
        rows, out = monitor.get_all_incidents(), io.StringIO()
        w = csv.DictWriter(out, fieldnames=monitor.FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows({k: csv_safe.csv_safe(v) for k, v in r.items()} for r in rows)          # stops spreadsheet formulas
        self._log(caller, "exported incidents CSV")
        events.audit("EXPORT_CSV", caller.who, caller.source, rows=len(rows))
        return out.getvalue()

    # ---- changes
    @allow("admin")
    def save_devices(self, caller, devices):
        clean, problem = shared.validate_devices([(str(n), str(ip)) for n, ip in devices])
        problem = problem or self._on_main(self.svc.save_devices if self.svc else None, clean, who=caller.who)
        if problem:
            raise Problem(problem)
        self._log(caller, f"saved {len(clean)} devices")
        return len(clean)

    @allow("admin")
    def answer_move(self, caller, name, new_ip, yes):
        self._on_main(self.svc.answer_move if self.svc else None, yes is True, name, new_ip, who=caller.who)
        self._log(caller, f"{'confirmed' if yes is True else 'refused'} that {name} moved to {new_ip}")

    @allow("admin")
    def set_password(self, caller, who, pw):
        if who not in ("admin", "viewer"):
            raise Problem("Choose admin or viewer.")
        self._good_password(pw)
        users.save(who, pw, who)
        self._log(caller, f"changed the {who} password")
        events.audit("PASSWORD_CHANGED", caller.who, caller.source, target=who)


API = Api()


def local(request):
    """For the window and for running from source: the same requests without a pipe, still as plain JSON."""
    return json.loads(json.dumps(API.call(json.loads(json.dumps(request)))))


import engine_actions      # noqa: E402,F401  (last: it puts its functions on the list above)
