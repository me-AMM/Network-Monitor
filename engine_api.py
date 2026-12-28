"""The only door from the web page to the engine: a fixed list of functions (every method marked with @allow).

The web page runs in its own process, as a Windows account that may read nothing of the data. It sends a request as plain JSON:
    {"do": "save_devices", "args": {...}, "token": "...", "ip": "192.168.1.20", "secure": true, "auto": false}
and gets one of these back:
    {"ok": ...}      {"error": "text for the user"}      {"refused": "login" / "idle" / "admin" / "https" / "setup"}

The engine checks the password and the code itself, and it checks the token again on EVERY request. So someone who breaks into the
web page process cannot read the database, the journal or a password hash, and cannot sign in without the password. What they could
still do is misuse the session of an admin who is signed in at that moment: "ip" and "secure" are only what the web page says."""
import csv, hashlib, io, json, os, secrets, threading, time

import csv_safe, events, kinds, monitor, scanflow, settings, shared, stories, totp, users

ADMIN_IDLE = 15 * 60           # an admin session ends after 15 minutes without a click
SESSION = 8 * 3600             # every session ends after 8 hours
STEP_SECONDS = 5 * 60          # time to type the code after the password
WRONG_FROM_ONE = 5             # wrong passwords or codes from one address: then it waits 5 minutes
WRONG_FOR_ONE = 10             # wrong codes for one user from any address: then this user's codes wait 5 minutes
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
        self.lock = threading.RLock()
        self.sessions = {}                # digest of the token -> {user, role, ver, last, ends}
        self.fails = {}                   # ip -> [failed attempts, locked until]
        self.steps = {}                   # id -> {user, ver, ip, expires, key}: the password was right, the code is still missing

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
        return {"user": caller.user, "role": caller.role, "has_admin": users.has_admin()}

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

    def _waits(self, who):
        return self.fails.get(who, [0, 0])[1] > time.time()

    def _locked_out(self, caller):
        if self._waits(caller.ip):
            raise Problem("Too many attempts. Try again in a few minutes.")

    def _failed(self, who, limit=WRONG_FROM_ONE):
        """Counts a wrong password or code. who = an address, or "code:<user>". True when it must wait now."""
        with self.lock:
            fails = self.fails.get(who, [0, 0])
            fails[0] += 1
            locked = fails[0] >= limit
            self.fails[who] = [0, time.time() + 300] if locked else fails
            return locked

    @allow()
    def login(self, caller, user, pw):
        """Returns {"token"} or, for an admin, {"step": id of the second step, "kind": "code" / "connect"}."""
        self._locked_out(caller)
        found = users.check(user, pw)
        if not found:
            # a password typed into the user name box must never reach the log
            name = user if user in users.load() else "unknown user"
            events.audit("LOGIN_LOCKED" if self._failed(caller.ip) else "LOGIN_FAILED", f"web:{name}", caller.source, result="fail")
            raise Problem("Wrong user name or password.")
        if found["role"] == "admin" and not caller.secure:
            self.fails.pop(caller.ip, None)
            events.audit("LOGIN_REFUSED", f"web:{user}", caller.source, result="refused", reason="admin sign-in over plain HTTP")
            raise Problem("Admin sign-in needs HTTPS. Use the https:// address, or sign in on the monitoring PC itself. "
                          "If you typed the admin password on this page, change it.")
        if self._needs_code(found):
            return self._second_step(caller, user, found)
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

    # ---- the second step for admins: a code from the authenticator app (totp.py)
    @staticmethod
    def _needs_code(user):
        return user["role"] == "admin"            # there is no setting to turn this off

    def _second_step(self, caller, name, user):
        connected = bool(user.get("totp"))
        if not connected and caller.ip not in LOOPBACK:            # else somebody with only the password could connect their own phone
            events.audit("LOGIN_REFUSED", f"web:{name}", caller.source, result="refused", reason="no authenticator app connected yet")
            raise Problem("Connect your authenticator app first: sign in once on the monitoring PC itself "
                          f"({shared.web_url('localhost')}).")
        sid, now = secrets.token_urlsafe(16), time.time()
        with self.lock:
            self.steps = {k: s for k, s in self.steps.items() if s["expires"] > now}
            self.steps[sid] = {"user": name, "ver": user["ver"], "ip": caller.ip, "expires": now + STEP_SECONDS,
                               "key": "" if connected else totp.new_key()}
        return {"step": sid, "kind": "code" if connected else "connect"}

    def _step(self, caller, sid):
        """The half-finished sign-in, or None when it is over or belongs to another address."""
        s = self.steps.get(sid) if isinstance(sid, str) else None
        if s is None or s["ip"] != caller.ip or s["expires"] < time.time() or not caller.secure:
            self.steps.pop(sid, None) if s else None
            return None
        return s

    @allow()
    def key_to_connect(self, caller, sid):
        """The key for the phone. Only while connecting it, never again afterwards."""
        with self.lock:
            s = self._step(caller, sid)
            return {"key": s["key"]} if s and s["key"] else None

    @allow()
    def login_code_step(self, caller, sid, code):
        """Returns {"token"} (with "recovery" codes after connecting), {"again": text} or {"over": "expired" / "locked" / "changed"}."""
        with self.lock:
            s = self._step(caller, sid)
            if s is None:
                return {"over": "expired"}
            name = s["user"]
            if self._waits(caller.ip) or self._waits(f"code:{name}"):
                self.steps.pop(sid)
                return {"over": "locked"}
            user = users.load().get(name)
            if user is None or user["ver"] != s["ver"]:
                self.steps.pop(sid)
                return {"over": "changed"}
            counter = totp.find(s["key"], code) if s["key"] else None
            how = ("new authenticator app" if counter else None) if s["key"] else users.use_code(name, code)
            if not how:
                locked = self._failed(caller.ip) | self._failed(f"code:{name}", WRONG_FOR_ONE)          # | : count both
                events.audit("LOGIN_CODE_LOCKED" if locked else "LOGIN_CODE_FAILED", f"web:{name}", caller.source, result="fail")
                if locked:
                    self.steps.pop(sid)
                    return {"over": "locked"}
                return {"again": "Wrong code. Every code works only once, so wait for the next one. If it keeps failing, check that "
                                 "the clocks of the phone and of the monitoring PC are right."}
            self.steps.pop(sid)
            answer = {}
            if s["key"]:
                answer["recovery"] = users.connect_app(name, s["key"], counter)
                events.audit("AUTHENTICATOR_CONNECTED", f"web:{name}", caller.source, target=name)
            for who in (caller.ip, f"code:{name}"):
                self.fails.pop(who, None)
            user = users.load()[name]
            if how == "recovery code":
                self._tell(f"A recovery code of {name} was used to sign in from {caller.ip}. {len(user['recovery'])} are left. "
                           "If this was not you, change the password now.")
            return dict(answer, **self._signed_in(caller, name, user, how))

    @allow()
    def login_cancel(self, caller, sid):
        with self.lock:
            if self._step(caller, sid):
                self.steps.pop(sid)

    def _tell(self, text):
        """Shown on the Devices page and sent by email or Telegram when that is on."""
        if self.svc:
            self.svc.events.put(("alert", text))
            self.svc.notify(text)

    @allow("admin")
    def recovery_left(self, caller):
        return len(users.load()[caller.user].get("recovery", []))

    @allow("admin")
    def new_recovery_codes(self, caller, code):
        """The old ones stop working. Needs a new code from the app, so an open browser alone is not enough."""
        with self.lock:
            self._locked_out(caller)
            if self._waits(f"code:{caller.user}"):
                raise Problem("Too many wrong codes. Try again in a few minutes.")
            if users.use_code(caller.user, code) != "authenticator app":
                self._failed(caller.ip)
                self._failed(f"code:{caller.user}", WRONG_FOR_ONE)
                events.audit("RECOVERY_CODES_REFUSED", caller.who, caller.source, result="fail")
                raise Problem("Wrong code. Type a new code from the authenticator app.")
            codes = users.new_recovery_codes(caller.user)
        events.audit("RECOVERY_CODES_RENEWED", caller.who, caller.source, target=caller.user)
        return codes

    def reset_admin(self, pw, who, source):
        """Forgotten password or lost phone. Only for the window and the command line on this PC, never for the web page."""
        self._good_password(pw)
        with self.lock:
            users.save("admin", pw, "admin")
            users.disconnect_app("admin")
            self.fails.clear()
            self.steps.clear()
        events.audit("ADMIN_SIGN_IN_RESET", who or events.desktop_actor(), source, target="admin")

    # ---- what the pages show
    @allow("viewer")
    def overview(self, caller):
        """All devices, and what is wrong with them. A viewer gets only the name, the status and the time."""
        with shared.LOCK:
            devices, snaps = list(shared.STATE["devices"]), dict(shared.STATE["snaps"])
            reports = list(shared.STATE["reports"])
            scans, busy = {n: dict(e or {}) for n, e in shared.STATE["scans"].items()}, dict(shared.STATE["busy"])
            moves = [dict(m, name=n) for n, m in sorted(shared.STATE["moves"].items())]
        rows = [{"name": n, "ip": ip, "status": snaps.get(n, {}).get("status", "not_checked"),
                 "time": snaps.get(n, {}).get("time", "never")} for n, ip in devices]
        if caller.role != "admin" or not caller.secure:
            return {"rows": [{k: r[k] for k in ("name", "status", "time")} for r in rows], "moves": [], "together": [], "system": []}
        still_open, chosen = [r for r in reports if r["status"] == "Open"], kinds.chosen()
        problems = {}
        for r in still_open:
            problems.setdefault(r["device_name"], []).append(stories.problem(r, stories.finding_for(r, scans.get(r["device_name"]))))
        for row in rows:
            entry = scans.get(row["name"])
            sc = scanflow.shown(entry)
            row.update(kind=chosen.get(row["name"]) or kinds.guess(entry), chosen=chosen.get(row["name"], ""),
                       type=sc["device_type"] if sc else "", risk=scanflow.device_risk(entry), problems=problems.pop(row["name"], []),
                       busy=busy.get(row["name"], ""),
                       scans={k: [r["scan"]["scanned_at"], r["scan"]["status"] == "ok" and not r.get("problem")] for k, r in (entry or {}).items() if r})
        kind_of, groups = {r["name"]: r["kind"] for r in rows}.get, []
        for g in stories.together(still_open):
            names = [r["device_name"] for r in g]
            groups.append({"names": names, "lead": stories.lead_of(names, kind_of), "since": g[0]["detected_at"]})
        return {"rows": rows, "moves": moves, "together": groups, "system": [p for left in problems.values() for p in left]}

    @allow("admin")
    def history(self, caller):
        """What happened, as short stories. Older resolved incidents are only in the exported file."""
        with shared.LOCK:
            reports, scans = list(shared.STATE["reports"]), dict(shared.STATE["scans"])
        chosen = kinds.chosen()
        return {"events": stories.history(reports, lambda n: chosen.get(n) or kinds.guess(scans.get(n))), "days": monitor.ARCHIVE_AFTER_DAYS}

    @allow("admin")
    def incidents(self, caller):
        with shared.LOCK:
            return {"rows": list(shared.STATE["reports"]), "days": monitor.ARCHIVE_AFTER_DAYS}

    @allow("admin")
    def device_details(self, caller, name):
        """Everything the scans of one device found: the newest scan, the older one of the other kind, and the UDP scan."""
        with shared.LOCK:
            if name not in dict(shared.STATE["devices"]):
                raise Problem("There is no device with this name.")
            entry = dict(shared.STATE["scans"].get(name) or {})
        s = scanflow.shown(entry)
        return {"shown": s, "other": entry.get("Deep" if s["scan_type"] == "Quick" else "Quick") if s else None, "udp": entry.get("UDP")}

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
