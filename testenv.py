"""Import this FIRST in every test. It keeps the tests away from your real data:
- all data files go to a new temporary folder (NETMON_DATA_DIR, which only works when running from source);
- the journal key is not read from or written to Windows Credential Manager."""
import atexit, os, shutil, sys, tempfile

TMP = tempfile.mkdtemp(prefix="netmon_test_")
os.environ["NETMON_DATA_DIR"] = TMP
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
atexit.register(shutil.rmtree, TMP, ignore_errors=True)


def use_temp_files():
    """Points every log and scan file at the temporary folder."""
    import monitor, scanner
    monitor.LOG_FILE = os.path.join(TMP, "monitor_log.txt")
    monitor.CSV_LOG = os.path.join(TMP, "monitor_log.csv")
    monitor.LOG_DIR = os.path.join(TMP, "logs")
    scanner.SCAN_DIR = os.path.join(TMP, "scans")
    return TMP


def password_is_enough():
    """For tests about other things: an admin signs in without the authenticator app. test_totp.py checks the real way."""
    import engine_api
    engine_api.API._needs_code = lambda user: False


def clean():
    """Empties the temporary folder (except the rules tables) and forgets everything kept in memory."""
    import engine_api, monitor, store
    store.db.close()
    engine_api.API.__init__()                    # no session, code or lockout from the test before
    engine_api.API.__dict__.pop("_needs_code", None)
    if "web" in sys.modules:
        sys.modules["web"].connect(engine_api.local)
    for name in set(os.listdir(TMP)) - {"rules.csv", "device_types.csv"}:
        path = os.path.join(TMP, name)
        shutil.rmtree(path, ignore_errors=True) if os.path.isdir(path) else os.remove(path)
    monitor._cache.update(rows=None, stamp=None)
    monitor.ALERTS.clear()
