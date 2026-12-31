"""Windows 进程工作集采样，以及仅在 GitHub 托管运行器上进行的同名网卡检查。"""

import contextlib
import ctypes
import json
from pathlib import Path
import secrets
import struct
import sys
import uuid


class ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def working_set_kib(pid):
    """直接读取与 Get-Process.WorkingSet64 相同的值，避免采样时启动 PowerShell。"""
    from ctypes import wintypes as win

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (win.DWORD, win.BOOL, win.DWORD)
    kernel.OpenProcess.restype = win.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = (win.HANDLE, ctypes.POINTER(ProcessMemoryCounters), win.DWORD)
    kernel.K32GetProcessMemoryInfo.restype = win.BOOL
    kernel.CloseHandle.argtypes = (win.HANDLE,)
    kernel.CloseHandle.restype = win.BOOL
    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not kernel.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return counters.WorkingSetSize // 1024
    finally:
        kernel.CloseHandle(handle)


def dll_path():
    # 宿主 Python 与被测程序的架构可以不同。
    with Path(sys.executable).open("rb") as image:
        image.seek(60)
        image.seek(struct.unpack("<I", image.read(4))[0] + 4)
        arch = {332: "x86", 34404: "amd64", 43620: "arm64"}[struct.unpack("<H", image.read(2))[0]]
    return Path(__file__).resolve().parents[1] / "src/inbound/tun/wintun" / (arch + ".dll")


def powershell(output, command):
    script = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + command
    code, result = output(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=45)
    if code:
        raise OSError(result.strip())
    return result.strip()


@contextlib.contextmanager
def held_adapter(output):
    name = "oxg" + secrets.token_hex(5)
    if powershell(output, f"@(Get-NetAdapter -IncludeHidden | Where-Object Name -eq '{name}').Count") != "0":
        raise OSError("adapter name is in use")
    dll = ctypes.WinDLL(str(dll_path()), use_last_error=True)
    helper = ctypes.WinDLL("Iphlpapi.dll")
    dll.WintunCreateAdapter.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
    dll.WintunCreateAdapter.restype = ctypes.c_void_p
    dll.WintunCloseAdapter.argtypes = [ctypes.c_void_p]
    dll.WintunCloseAdapter.restype = None
    dll.WintunGetAdapterLUID.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)]
    dll.WintunGetAdapterLUID.restype = None
    # 不启动 session，模拟由另一个进程持有、暂时空闲的 Wintun 网卡。
    handle = dll.WintunCreateAdapter(name, "oxidepath-test", None)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        luid, index, guid = ctypes.c_uint64(), ctypes.c_uint32(), ctypes.create_string_buffer(16)
        dll.WintunGetAdapterLUID(handle, ctypes.byref(luid))
        for function, result in ((helper.ConvertInterfaceLuidToIndex, index), (helper.ConvertInterfaceLuidToGuid, guid)):
            function.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p]
            function.restype = ctypes.c_uint32
            code = function(ctypes.byref(luid), ctypes.byref(result))
            if code:
                raise ctypes.WinError(code)
        identifier = str(uuid.UUID(bytes_le=guid.raw))
        powershell(output, f"""
            $i={index.value}
            $ours=@(Get-NetAdapter -IncludeHidden | Where-Object {{
                $_.ifIndex -eq $i -and $_.Name -eq '{name}' -and [guid]$_.InterfaceGuid -eq [guid]'{identifier}'
            }})
            if ($i -eq 0 -or $ours.Count -ne 1) {{ throw 'unexpected adapter identity' }}
            New-NetIPAddress -InterfaceIndex $i -IPAddress '192.0.2.233' -PrefixLength 32 -SkipAsSource $true -PolicyStore ActiveStore | Out-Null
            Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 88 -PolicyStore ActiveStore
            Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses @('192.0.2.53')
        """)
        yield name, index.value, identifier
    finally:
        # 只用创建时的句柄关闭设备，绝不按名字删除网卡。
        dll.WintunCloseAdapter(handle)


def stable(state):
    # Windows 可在空闲网卡建立数秒后自动补充 APIPA。手工配置的链路本地地址仍需比较。
    return {**state, "ips": [ip for ip in state["ips"] if ip["manual"] or not ip["address"].startswith("169.254.")]}


def state(output, index):
    return json.loads(powershell(output, f"""
        $i={index}
        $a=@(Get-NetAdapter -IncludeHidden | Where-Object ifIndex -eq $i)
        if ($a.Count -ne 1) {{ throw 'test adapter disappeared' }}
        $iface=Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4
        $ips=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object InterfaceIndex -eq $i | Sort-Object IPAddress |
            ForEach-Object {{ @{{address=$_.IPAddress;prefix=$_.PrefixLength;manual=($_.PrefixOrigin -eq 'Manual')}} }})
        $routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {{
            $_.InterfaceIndex -eq $i -and ($_.Protocol -ne 'Local' -or $_.DestinationPrefix -in @('198.51.100.0/24','198.18.0.0/16'))
        }} | ForEach-Object {{ $_.DestinationPrefix + ' via ' + $_.NextHop + ' metric ' + $_.RouteMetric }} | Sort-Object)
        $dns=@((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses)
        [ordered]@{{alias=$a[0].Name;guid=([guid]$a[0].InterfaceGuid).ToString();index=$i;dns=$dns;ips=$ips;
            mtu=$iface.NlMtu;metric=$iface.InterfaceMetric;routes=$routes}} | ConvertTo-Json -Compress -Depth 4
    """))


def collision(smoke, output):
    from platform_smoke import free_ports

    host = smoke.host
    with held_adapter(output) as (name, index, guid):
        # 新建 Wintun 网卡时 Windows 可能重划动态 UDP 排除端口段，此处重新确认空闲端口。
        previous = (smoke.mixed, smoke.controller, smoke.dns)
        smoke.mixed, smoke.controller, smoke.dns = free_ports(3)
        config = smoke.config()
        config["tun"].update({"device": name, "dns-mode": "hijack", "strict-route": False})
        host.write("config.yaml", json.dumps(config))
        try:
            smoke.start()
            before = state(output, index)
            if (before["alias"] != name or before["guid"] != guid or before["dns"] != ["192.0.2.53"]
                    or before["metric"] != 88 or not before["mtu"] or before["routes"]
                    or "192.0.2.233" not in [ip["address"] for ip in before["ips"]]):
                raise OSError(f"invalid adapter baseline: {before}")
            enable = smoke.set_tun(True)
            enabled = state(output, index)
            disable = smoke.set_tun(False)
            disabled = state(output, index)
            stopped = host.stop()
            after = state(output, index)
            if (enable, disable, stopped) != (204, 204, True):
                return [enable, disable, stopped]
            if any(stable(item) != stable(before) for item in (enabled, disabled, after)):
                return {"before": before, "enabled": enabled, "disabled": disabled, "stopped": after}
            return "unchanged"
        finally:
            if host.running():
                host.stop(force=True)
            smoke.mixed, smoke.controller, smoke.dns = previous


def reload_adapter(smoke, output):
    config = smoke.config()
    name = config["tun"]["device"]

    def current():
        index = int(powershell(output, f"(Get-NetAdapter -Name '{name}' -IncludeHidden).ifIndex"))
        return state(output, index)

    before = current()
    config["tun"].update({"enable": True, "mtu": 1370})
    smoke.host.write("config.yaml", json.dumps(config))
    try:
        result = smoke.reload()
        if result != [204, "ok"]:
            return result
        after = current()
        if (before["mtu"] == 1370 or after["mtu"] != 1370 or before["guid"] != after["guid"]
                or after["alias"] != name or "198.18.0.2" not in after["dns"]
                or not any(route.startswith("198.51.100.0/24 via 198.18.0.2 ") for route in after["routes"])):
            return {"before": before, "after": after}
        return smoke.tun_fetch("198.51.100.16")
    finally:
        smoke.host.write("config.yaml", json.dumps(smoke.config()))
