"""Non-administrator launcher for the local scanner; native service deployment is separate."""
from pathlib import Path
import socket
import subprocess
import time

from .local import directory
from .process_limits import ProcessJob
from .upload_security import ClamAV


def paths():
    base = Path(__file__).resolve().parent.parent / "tools" / "clamav"
    binary = base / "clamav-1.5.5.win.x64" / "clamd.exe"
    definitions = base / "database"
    if not binary.is_file() or not ((definitions / "daily.cvd").exists() or (definitions / "daily.cld").exists()):
        raise RuntimeError("Install the scanner and signed definitions with .\\setup-clamav.ps1 before starting.")
    return binary, definitions


def start(root):
    binary, definitions = paths()
    scanner = root / "scanner"
    directory(scanner)
    directory(scanner / "temp")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = scanner / "clamd.conf"
    config.write_text(f'DatabaseDirectory "{definitions}"\nTemporaryDirectory "{scanner / "temp"}"\n'
                      f'TCPSocket {port}\nTCPAddr 127.0.0.1\nStreamMaxLength 5M\nMaxThreads 2\nMaxQueue 4\n'
                      'MaxConnectionQueueLength 4\nReadTimeout 5\nCommandReadTimeout 5\nSendBufTimeout 500\n'
                      'MaxScanTime 4000\nMaxScanSize 10M\nMaxFileSize 5M\nMaxRecursion 8\nMaxFiles 50\n'
                      'AlertExceedsMax yes\nAlertEncrypted yes\nAlertBrokenMedia yes\nBytecode no\nSelfCheck 60\nExitOnOOM yes\n', encoding="utf-8")
    process = subprocess.Popen([str(binary), "--config-file=" + str(config), "--foreground"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW)
    job = None
    try:
        job = ProcessJob(process.pid, memory_mb=3072, cpu_seconds=0, processes=1)
        for _ in range(120):
            if process.poll() is not None:
                raise RuntimeError("ClamAV stopped during initialization. Check definitions and available memory.")
            try:
                ClamAV(port).healthy()
                return process, job, port
            except Exception:
                time.sleep(0.25)
        raise RuntimeError("ClamAV did not become ready with current signatures.")
    except BaseException:
        if job:
            job.close()
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        raise
