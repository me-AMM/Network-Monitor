"""Only one running copy per data folder (security task NM-SEC-01)."""
import os


class AlreadyRunning(Exception):
    """Another copy of Network Monitor already uses this data folder."""


class SingleInstance:
    """Exclusive OS lock on <data_dir>/networkmonitor.lock.

    The OS releases the lock automatically when the process exits or crashes,
    so a leftover lock file never blocks the next start.
    """

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "networkmonitor.lock")
        self._fh = None

    def acquire(self):
        fh = open(self.path, "a+")
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)  # lock byte 0, no wait
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            raise AlreadyRunning(self.path)
        self._fh = fh  # keep the handle open for the whole life of the process
        return self
