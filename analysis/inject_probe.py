import ctypes
import sys
from ctypes import wintypes

pid = int(sys.argv[1])
dll = r'C:\serverside_re\infogate\analysis\oracle_probe.dll'
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CreateRemoteThread.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.OpenProcess.restype = wintypes.HANDLE
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.CreateRemoteThread.restype = wintypes.HANDLE
h = k32.OpenProcess(0x0000042A, False, pid)  # VM_WRITE|VM_OPERATION|CREATE_THREAD|QUERY_INFO
if not h:
    raise SystemExit('OpenProcess failed %d' % ctypes.get_last_error())
b = dll.encode('utf-16-le') + b'\0\0'
addr = k32.VirtualAllocEx(h, None, len(b), 0x1000 | 0x2000, 0x04)
k32.WriteProcessMemory(h, addr, b, len(b), None)
load = k32.GetProcAddress(k32.GetModuleHandleW('kernel32.dll'), b'LoadLibraryW')
thread = k32.CreateRemoteThread(h, None, 0, load, addr, 0, None)
if not thread:
    raise SystemExit('CreateRemoteThread failed %d' % ctypes.get_last_error())
ctypes.windll.kernel32.WaitForSingleObject(thread, 10000)
print('injected into', pid, 'addr', hex(addr))
