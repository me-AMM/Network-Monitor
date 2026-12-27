"""The connection between the engine service (SYSTEM) and the web page service (a low-privilege account): a named pipe.

A named pipe exists only inside this PC. One request is one connection: 4 bytes with the length, then JSON, both ways.
- Only SYSTEM and the web page's own account can open it (the permission list), and never from another PC.
- The web page's account cannot offer a pipe with this name itself, and the engine refuses to start when the name is taken.
- The web page checks that the pipe belongs to SYSTEM before it sends anything: otherwise another program could pretend to be
  the engine while the engine is off, and collect passwords."""
import json, struct, threading, time

import pywintypes, win32file, win32pipe, win32security, winerror

from data_dir import WEB_ACCOUNT

NAME = r"\\.\pipe\NetworkMonitorEngine"
MAX_REQUEST, MAX_ANSWER = 8 * 1024 * 1024, 64 * 1024 * 1024
CONNECTIONS = 8                                # as many as the web page has threads
BUSY = 15                                      # seconds to wait for a free connection
_USE = 0x12019B                                # read and write, but not FILE_CREATE_PIPE_INSTANCE (0x4)
_PIPE_REJECT_REMOTE_CLIENTS, _FIRST_INSTANCE = 0x8, 0x80000
_SQOS_IDENTIFICATION = 0x100000 | 0x10000      # the engine may see who we are, not act as us


class EngineOff(OSError):
    """The engine does not answer."""


OWNER, CLIENT = "S-1-5-18", WEB_ACCOUNT            # SYSTEM, and the web page (the tests use their own account)


def _read(handle, limit):
    def exactly(n):
        data = b""
        while len(data) < n:
            part = win32file.ReadFile(handle, min(n - len(data), 65536))[1]
            if not part:
                raise ValueError("The connection ended too early.")
            data += part
        return data
    size, = struct.unpack("<I", exactly(4))
    if size > limit:
        raise ValueError("The message is too long.")
    return json.loads(exactly(size))


def _write(handle, value):
    data = json.dumps(value).encode()
    win32file.WriteFile(handle, struct.pack("<I", len(data)) + data)


class Server:
    """answer(request) runs on one of these threads."""
    def __init__(self, answer):
        self.answer, self.stopping = answer, False
        descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"O:{OWNER}D:P(A;;FA;;;{OWNER})(A;;{_USE:#x};;;{CLIENT})", win32security.SDDL_REVISION_1)
        self.security = win32security.SECURITY_ATTRIBUTES()
        self.security.SECURITY_DESCRIPTOR = descriptor
        first = self._instance(_FIRST_INSTANCE)                  # raises when another program has the name
        for handle in [first] + [self._instance() for _ in range(CONNECTIONS - 1)]:
            threading.Thread(target=self._serve, args=(handle,), daemon=True, name="pipe").start()

    def _instance(self, flags=0):
        return win32pipe.CreateNamedPipe(NAME, win32pipe.PIPE_ACCESS_DUPLEX | flags, win32pipe.PIPE_TYPE_BYTE
                                         | win32pipe.PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS, CONNECTIONS, 65536, 65536, 0, self.security)

    def _serve(self, handle):
        while not self.stopping:
            try:
                try:
                    win32pipe.ConnectNamedPipe(handle, None)
                except pywintypes.error as e:
                    if e.winerror != winerror.ERROR_PIPE_CONNECTED:
                        raise
                if not self.stopping:
                    _write(handle, self.answer(_read(handle, MAX_REQUEST)))
                    win32file.FlushFileBuffers(handle)          # wait until the other side has read it
            except Exception:
                pass                                            # a broken request or connection: only this one ends
            try:
                win32pipe.DisconnectNamedPipe(handle)
            except pywintypes.error:
                pass
        win32file.CloseHandle(handle)

    def stop(self):
        self.stopping = True
        for _ in range(CONNECTIONS):                            # wakes every waiting thread
            try:
                win32file.CloseHandle(win32file.CreateFile(NAME, win32file.GENERIC_READ, 0, None, win32file.OPEN_EXISTING, 0, None))
            except pywintypes.error:
                pass


def _connect():
    """Waits for a free connection. Another request can take it first, so it tries again until BUSY seconds are over."""
    end = time.monotonic() + BUSY
    while True:
        try:
            return win32file.CreateFile(NAME, _USE, 0, None, win32file.OPEN_EXISTING, _SQOS_IDENTIFICATION, None)
        except pywintypes.error as e:
            if e.winerror != winerror.ERROR_PIPE_BUSY:
                raise
        left = end - time.monotonic()
        if left <= 0:
            raise EngineOff("The engine is busy.")
        try:
            win32pipe.WaitNamedPipe(NAME, max(1, int(left * 1000)))
        except pywintypes.error as e:
            if e.winerror != winerror.ERROR_SEM_TIMEOUT:
                raise


def ask(request):
    """Sends one request to the engine and returns its answer. Raises EngineOff."""
    handle = None
    try:
        handle = _connect()
        owner = win32security.GetSecurityInfo(handle, win32security.SE_KERNEL_OBJECT, win32security.OWNER_SECURITY_INFORMATION)
        if win32security.ConvertSidToStringSid(owner.GetSecurityDescriptorOwner()) != OWNER:
            raise EngineOff("Another program pretends to be the engine.")
        _write(handle, request)
        return _read(handle, MAX_ANSWER)
    except (pywintypes.error, ValueError) as e:
        raise EngineOff(str(e)) from e
    finally:
        if handle is not None:
            win32file.CloseHandle(handle)
