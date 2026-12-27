"""Runs the engine as a Windows service: it starts with the PC, before anyone signs in, and has no window.

Windows starts  NetworkMonitor.exe --service  as SYSTEM (the setup registers it). host() connects to Windows' service
manager, which then calls SvcDoRun, and SvcStop when the service must stop or the PC shuts down.

After a crash the program ends without saying "stopped". Windows sees that and starts it again after a minute. A problem that
a new start cannot solve (the window is open, the journal key is missing) is written down, and the service stops normally."""
import os, threading, traceback

import pywintypes, servicemanager, win32service, win32serviceutil

import app, keystore, monitor
from single_instance import AlreadyRunning

NAME = "NetworkMonitor"             # the same name as in installer.iss


def report(text):
    """To the Windows event log and to monitor_log.txt."""
    for write in (servicemanager.LogErrorMsg, lambda t: monitor.log_text(f"{monitor.now()} | service | {t}")):
        try:
            write(text)
        except Exception:
            pass                                    # the other place still has it


class EngineService(win32serviceutil.ServiceFramework):
    _svc_name_ = NAME
    _svc_display_name_ = "Network Monitor"

    def __init__(self, args):
        super().__init__(args)
        self.stopping = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=20000)
        self.stopping.set()

    SvcShutdown = SvcStop

    def SvcDoRun(self):
        try:
            app.run_service(self.stopping)
        except AlreadyRunning:
            report("Network Monitor is already open as a window. Quit it (tray icon > Quit), then start this service.")
        except keystore.KeyMissing as e:
            report(str(e))
        except BaseException:
            report("Network Monitor stopped because of an error. Windows starts it again.\n" + traceback.format_exc())
            os._exit(1)


def host():
    """Called for --service. Returns only when the service has stopped."""
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(EngineService)
    try:
        servicemanager.StartServiceCtrlDispatcher()
    except pywintypes.error as e:
        if e.winerror != 1063:                      # 1063: not started by Windows' service manager
            raise
        app.show_message("--service is only for Windows itself. Start the service \"Network Monitor\" in services.msc.")
        return 2
    os._exit(0)                                     # do not wait for a running nmap: it would keep the data folder locked


def is_running():
    try:
        return win32serviceutil.QueryServiceStatus(NAME)[1] in (win32service.SERVICE_RUNNING, win32service.SERVICE_START_PENDING)
    except Exception:                               # not installed
        return False
