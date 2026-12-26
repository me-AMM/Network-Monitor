"""Import this FIRST in every test. It keeps the tests away from your real data:
- all data files go to a new temporary folder (NETMON_DATA_DIR, which only works when running from source);
- the journal key is not read from or written to Windows Credential Manager."""
import atexit, os, shutil, tempfile

TMP = tempfile.mkdtemp(prefix="netmon_test_")
os.environ["NETMON_DATA_DIR"] = TMP
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
atexit.register(shutil.rmtree, TMP, ignore_errors=True)


def use_temp_files():
    """Points every incident, log and scan file at the temporary folder (also on version 4.2.0 code)."""
    import monitor, scan_incidents, scanflow, scanner
    monitor.CSV_FILE = os.path.join(TMP, "devices.csv")
    monitor.INCIDENT_FILE = os.path.join(TMP, "incident_reports.csv")
    monitor.ARCHIVE_FILE = os.path.join(TMP, "incident_archive.csv")
    monitor.LOG_FILE = os.path.join(TMP, "monitor_log.txt")
    monitor.CSV_LOG = os.path.join(TMP, "monitor_log.csv")
    monitor.LOG_DIR = os.path.join(TMP, "logs")
    scan_incidents.SCAN_DIR = scanflow.SCAN_DIR = scanner.SCAN_DIR = os.path.join(TMP, "scans")
    return TMP


def clean():
    """Empties the temporary folder and forgets the incident list kept in memory."""
    import monitor
    for name in os.listdir(TMP):
        path = os.path.join(TMP, name)
        shutil.rmtree(path, ignore_errors=True) if os.path.isdir(path) else os.remove(path)
    monitor._cache.update(rows=None, stamp=None, path=None)
    if "base" in monitor._cache:
        monitor._cache["base"] = None
    monitor.ALERTS.clear()
