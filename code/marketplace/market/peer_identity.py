"""Authenticate the owner of an established local scanner TCP connection on Windows."""
import ctypes
import socket
import struct


def require_service_peer(connection, service_account):
    import win32api
    import win32con
    import win32security
    class Entry(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint32) for name in ("state", "local_ip", "local_port", "remote_ip", "remote_port", "pid")]
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    api.GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
                                        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
    size = ctypes.c_uint32()
    result = api.GetExtendedTcpTable(None, ctypes.byref(size), False, socket.AF_INET, 5, 0)
    if result not in (0, 122) or size.value > 16 * 1024 * 1024:
        raise OSError("Cannot authenticate local scanner")
    buffer = ctypes.create_string_buffer(size.value)
    if api.GetExtendedTcpTable(buffer, ctypes.byref(size), False, socket.AF_INET, 5, 0):
        raise OSError("Cannot authenticate local scanner")
    count = ctypes.c_uint32.from_buffer(buffer).value
    if 4 + count * ctypes.sizeof(Entry) > len(buffer):
        raise OSError("Invalid connection ownership table")
    server_port = connection.getpeername()[1]
    client_port = connection.getsockname()[1]
    expected = win32security.LookupAccountName(None, service_account)[0]
    for index in range(count):
        row = Entry.from_buffer(buffer, 4 + index * ctypes.sizeof(Entry))
        if (row.state == 5 and socket.ntohs(row.local_port & 0xffff) == server_port
                and socket.ntohs(row.remote_port & 0xffff) == client_port
                and socket.inet_ntoa(struct.pack("=I", row.local_ip)) == "127.0.0.1"
                and socket.inet_ntoa(struct.pack("=I", row.remote_ip)) == "127.0.0.1"):
            process = win32api.OpenProcess(0x1000, False, row.pid)
            try:
                token = win32security.OpenProcessToken(process, win32con.TOKEN_QUERY)
                try:
                    if win32security.GetTokenInformation(token, win32security.TokenUser)[0] != expected:
                        raise OSError("Unexpected scanner identity")
                    return
                finally:
                    token.Close()
            finally:
                process.Close()
    raise OSError("Scanner connection owner unavailable")
