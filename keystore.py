"""The secret key of the tamper-evident journal (security task NM-SEC-04).

It is in the file journal.key in the private data folder. Up to 4.3.0 it was in the Windows Credential Manager of the
person who used the app. The Windows service runs as another account and cannot see it there, so the first start (or the
setup) copies it to the file. The old copy stays where it is.

An existing journal never gets a new key: every line would then look as if someone had edited it."""
import base64
import hmac
import json
import os
import secrets

import journal

try:
    import keyring
    from keyring.errors import KeyringError
except Exception:                       # not installed: only the file is used
    keyring = None

    class KeyringError(Exception):
        pass

SERVICE, NAME = "NetworkMonitor", "journal-key"


class KeyMissing(Exception):
    """There is a journal, but its key cannot be found."""
    def __init__(self):
        super().__init__("The key of the tamper-evident log was not found. Start Network Monitor once with the Windows account "
                         "that used it before. If that account is gone, rename the folder data\\journal: a new log then "
                         "starts, and the old one stays as it is.")


def _from_file(path):
    try:
        with open(path, "rb") as f:
            return f.read() or None
    except FileNotFoundError:
        return None


def _from_windows():
    try:
        stored = keyring.get_password(SERVICE, NAME) if keyring else None
        return base64.b64decode(stored) if stored else None
    except (KeyringError, RuntimeError, OSError, ValueError):
        return None


def _save(path, key):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):                                # a key that does not fit this journal: keep it, do not use it
        os.replace(path, path + ".unused")
    with open(path + ".new", "wb") as f:
        f.write(key)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)


def _fits(key, log):
    """True when this key signed the first line of the journal."""
    try:
        with open(log, encoding="utf-8") as f:
            entry = json.loads(f.readline())
        return hmac.compare_digest(entry["hash"], journal._sign(key, entry))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def load_journal_key(path, log):
    """The 32-byte key. path = the key file, log = the journal it belongs to."""
    in_file = _from_file(path)
    found = [k for k in (in_file, _from_windows()) if k]
    key = next((k for k in found if _fits(k, log)), found[0] if found else None)
    if key is None:
        if os.path.exists(log) and os.path.getsize(log):
            raise KeyMissing()
        key = secrets.token_bytes(32)
    if key != in_file:
        _save(path, key)
    return key
