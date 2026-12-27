"""The two users of the web page (admin and viewer). Used by the engine only.

Of a password and of a recovery code only a hash is stored. The key of the authenticator app must be stored itself, because the engine
calculates the codes from it; the data folder can be read by Administrators and SYSTEM only."""
import threading

from werkzeug.security import check_password_hash, generate_password_hash

import store, totp

MIN_PASSWORD = 8
_lock = threading.Lock()
_NOBODY = generate_password_hash("nobody has this password")


def load():
    return store.db.get("users", {})


def _change(name, **fields):
    """A new version ends every older session of this user."""
    users = load()
    user = dict(users.get(name, {}), **fields)
    users[name] = dict({k: v for k, v in user.items() if v is not None}, ver=user.get("ver", 0) + 1)
    store.db.put("users", users)


def save(name, password, role):
    """A new password. The authenticator app stays connected."""
    with _lock:
        _change(name, hash=generate_password_hash(password), role=role)


def has_admin():
    return any(u.get("role") == "admin" for u in load().values())


def check(name, password):
    """The user when the password is right, else None. A name that does not exist takes just as long."""
    user = load().get(name)
    right = check_password_hash(user["hash"] if user else _NOBODY, password)
    return user if user and right else None


# ---------------------------------------------------------------- the authenticator app
def connect_app(name, key, used):
    """Returns the recovery codes. This is the only moment they exist as text."""
    codes = totp.new_recovery_codes()
    with _lock:
        _change(name, totp=key, used=used, recovery=[totp.digest(c) for c in codes])
    return codes


def disconnect_app(name):
    with _lock:
        if name in load():
            _change(name, totp=None, used=None, recovery=None)


def use_code(name, typed):
    """Accepts a code once: "authenticator app", "recovery code", or None when it is wrong. What was used is saved first."""
    with _lock:
        users = load()
        user = users.get(name) or {}
        if not user.get("totp"):
            return None
        counter = totp.find(user["totp"], typed, user.get("used", 0))
        if counter:
            user["used"], how = counter, "authenticator app"
        elif totp.digest(typed) in user["recovery"]:
            user["recovery"].remove(totp.digest(typed))
            how = "recovery code"
        else:
            return None
        store.db.put("users", users)
        return how


def new_recovery_codes(name):
    codes = totp.new_recovery_codes()
    with _lock:
        users = load()
        users[name]["recovery"] = [totp.digest(c) for c in codes]
        store.db.put("users", users)
    return codes
