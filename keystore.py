"""The secret key of the tamper-evident journal (security task NM-SEC-04).

Kept in Windows Credential Manager (the keyring package). When Credential Manager cannot be used, it falls back
to a file in the journal folder."""
import base64
import os
import secrets

try:
    import keyring
    from keyring.errors import KeyringError
except Exception:                       # not installed: use the fallback file
    keyring = None

    class KeyringError(Exception):
        pass

SERVICE, NAME = "NetworkMonitor", "journal-key"


def load_journal_key(fallback_path):
    """32-byte secret for the journal HMAC. Created once, then reused."""
    try:
        if keyring is None:
            raise KeyringError("keyring is not installed")
        stored = keyring.get_password(SERVICE, NAME)   # Windows Credential Manager
        if stored:
            return base64.b64decode(stored)
        key = secrets.token_bytes(32)
        keyring.set_password(SERVICE, NAME, base64.b64encode(key).decode())
        return key
    except (KeyringError, RuntimeError, OSError):
        # Credential Manager not available (for example the keyring package is missing): a file in the journal folder
        if os.path.exists(fallback_path):
            with open(fallback_path, "rb") as f:
                return f.read()
        os.makedirs(os.path.dirname(fallback_path), exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(fallback_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key
