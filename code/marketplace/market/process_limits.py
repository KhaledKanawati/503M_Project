"""Hard decoder limits installed before any uploaded bytes are written to the child."""
import os


def linux_limits(pid, memory_mb, cpu_seconds, processes):
    import resource
    if not hasattr(resource, "prlimit"):
        raise RuntimeError("This Linux deployment needs prlimit support")
    # Lower both soft and hard bounds; an unprivileged worker cannot raise them.
    limits = [(resource.RLIMIT_AS, memory_mb * 1024 * 1024), (resource.RLIMIT_CORE, 0),
              (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_NOFILE, 32),
              (resource.RLIMIT_NPROC, processes)]
    if cpu_seconds:
        limits.append((resource.RLIMIT_CPU, cpu_seconds))
    for kind, value in limits:
        resource.prlimit(pid, kind, (value, value))


class ProcessJob:
    def __init__(self, pid, *, memory_mb=256, cpu_seconds=3, processes=1):
        self.handle = None
        if os.name != "nt":
            linux_limits(pid, memory_mb, cpu_seconds, processes)
            return
        import win32api
        import win32con
        import win32job
        self.handle = win32job.CreateJobObject(None, "")
        try:
            limits = win32job.QueryInformationJobObject(self.handle, win32job.JobObjectExtendedLimitInformation)
            basic = limits["BasicLimitInformation"]
            basic["LimitFlags"] = (win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                   win32job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                                   win32job.JOB_OBJECT_LIMIT_PROCESS_MEMORY)
            if cpu_seconds:
                basic["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_PROCESS_TIME
            basic["ActiveProcessLimit"] = processes
            basic["PerProcessUserTimeLimit"] = cpu_seconds * 10_000_000
            limits["ProcessMemoryLimit"] = memory_mb * 1024 * 1024
            win32job.SetInformationJobObject(self.handle, win32job.JobObjectExtendedLimitInformation, limits)
            process = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, pid)
            try:
                win32job.AssignProcessToJobObject(self.handle, process)
            finally:
                process.Close()
            win32job.SetInformationJobObject(self.handle, win32job.JobObjectBasicUIRestrictions,
                                            {"UIRestrictionsClass": 255})
            if not cpu_seconds:
                # Long-running services use a 30% CPU hard cap rather than a lifetime CPU deadline.
                import ctypes
                class Rate(ctypes.Structure):
                    _fields_ = [("ControlFlags", ctypes.c_uint32), ("CpuRate", ctypes.c_uint32)]
                rate = Rate(1 | 4, 3000)
                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
                if not kernel.SetInformationJobObject(int(self.handle), 15, ctypes.byref(rate), ctypes.sizeof(rate)):
                    raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle is not None:
            self.handle.Close()
            self.handle = None
