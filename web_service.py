"""The web page as its own Windows service, with an account that has almost no rights ("NT SERVICE\\NetworkMonitorWeb").

It may read the program and use its own folder "web" (the HTTPS certificate and its key). It cannot open the data folder. Everything
it shows comes from the engine, through the pipe (pipe.py, engine_api.py). Windows starts  NetworkMonitor.exe --web-service.

This file must not import any part of the engine (test_split.py checks that)."""
import os, threading, traceback

import pywintypes, servicemanager, win32service, win32serviceutil

import data_dir, pipe, web

CHECK_EVERY = 5                     # seconds between two looks at the settings


def _settings():
    try:
        return pipe.ask({"do": "web_settings"}).get("ok")
    except pipe.EngineOff:
        return None


def run(stopping, say=lambda text: None):
    """Serves the page until stopping is set. Waits for the engine, and starts again with new settings when they change."""
    web.connect(pipe.ask)
    said = None
    while not stopping.is_set():
        cfg = _settings()
        certificate = web.certificate_fingerprint()
        if cfg:
            web.start(cfg)
            certificate = web.certificate_fingerprint()
            if not web.shared.WEB["port"] and web.shared.WEB["error"] != said:
                said = web.shared.WEB["error"]
                say(said)
        while not stopping.wait(CHECK_EVERY if cfg else 1):
            new = _settings()
            if new and (new != cfg or not web.shared.WEB["port"] or web.certificate_fingerprint() != certificate):
                break
        web.stop()


class WebService(win32serviceutil.ServiceFramework):
    _svc_name_ = data_dir.WEB_SERVICE
    _svc_display_name_ = "Network Monitor web page"

    def __init__(self, args):
        super().__init__(args)
        self.stopping = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=10000)
        self.stopping.set()

    SvcShutdown = SvcStop

    def SvcDoRun(self):
        try:
            run(self.stopping, servicemanager.LogErrorMsg)
        except BaseException:
            servicemanager.LogErrorMsg("The web page stopped because of an error. Windows starts it again.\n" + traceback.format_exc())
            os._exit(1)


def host():
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(WebService)
    try:
        servicemanager.StartServiceCtrlDispatcher()
    except pywintypes.error as e:
        if e.winerror != 1063:                      # 1063: not started by Windows' service manager
            raise
        return 2
    os._exit(0)
