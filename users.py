"""The two users of the web page (admin and viewer). Only a hash of each password is stored. Used by the engine only."""
import threading

from werkzeug.security import check_password_hash, generate_password_hash

import store

MIN_PASSWORD = 8
_lock = threading.Lock()
_NOBODY = generate_password_hash("nobody has this password")


def load():
    return store.db.get("users", {})


def save(name, password, role):
    with _lock:
        users = load()
        ver = users.get(name, {}).get("ver", 0) + 1          # a new version ends every older session of this user
        users[name] = {"hash": generate_password_hash(password), "role": role, "ver": ver}
        store.db.put("users", users)


def has_admin():
    return any(u.get("role") == "admin" for u in load().values())


def check(name, password):
    """The user when the password is right, else None. A name that does not exist takes just as long."""
    user = load().get(name)
    right = check_password_hash(user["hash"] if user else _NOBODY, password)
    return user if user and right else None
