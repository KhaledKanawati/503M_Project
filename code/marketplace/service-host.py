"""SCM entry point. Installed only by setup-services.ps1 under a virtual service identity."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import servicemanager
import win32event
import win32service
import win32serviceutil
from market.process_limits import ProcessJob


class Host(win32serviceutil.ServiceFramework):
    _svc_name_ = "MarketSquare"

    def __init__(self, args):
        super().__init__(args)
        self.stopping = win32event.CreateEvent(None, False, False, None)
        self.process = None
        self.job = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stopping)

    def SvcDoRun(self):
        try:
            config = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
            command = config["command"]
            if not command or any(type(v) is not str for v in command):
                raise ValueError("Invalid service command")
            environment = {"SYSTEMROOT": str(Path(__import__("os").environ["SYSTEMROOT"])),
                           "PATH": config["runtime"], "TEMP": config["temp"], "TMP": config["temp"]}
            self.process = subprocess.Popen(command, cwd=config["cwd"], env=environment,
                                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)
            self.job = ProcessJob(self.process.pid, memory_mb=config["memory_mb"],
                                   cpu_seconds=0, processes=config["processes"])
            # Child Python entry points wait for this line before reading keys or opening sockets.
            self.process.stdin.write(b"START\n")
            self.process.stdin.close()
            while self.process.poll() is None:
                if win32event.WaitForSingleObject(self.stopping, 500) == win32event.WAIT_OBJECT_0:
                    return
            if self.process.returncode:
                raise RuntimeError("Service child exited")
        except Exception as error:
            # The Windows event log supplies an independent service-failure signal.
            servicemanager.LogErrorMsg("Market Square service failure: " + type(error).__name__)
            raise
        finally:
            if self.job:
                self.job.close()
            if self.process:
                self.process.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("This entry point is managed by Windows Service Control Manager.")
    Host._svc_name_ = sys.argv[1]
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(Host)
    servicemanager.StartServiceCtrlDispatcher()
