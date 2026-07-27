"""New-process watch: what started, from where, launched by what.

Signature checking uses WinVerifyTrust directly (ctypes) rather than shelling out to
Get-AuthenticodeSignature per process, and only runs on binaries outside the trusted
system directories -- verifying every svchost.exe would burn CPU to learn nothing.
"""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

import psutil

from . import Poller

_env = os.environ.get
SUSPICIOUS_DIRS = [d.lower() for d in filter(None, (
    _env("TEMP"), _env("TMP"),
    os.path.join(_env("LOCALAPPDATA", ""), "Temp"),
    os.path.join(_env("USERPROFILE", ""), "Downloads"),
    _env("PUBLIC"),
    os.path.join(_env("SystemDrive", "C:") + "\\", "$Recycle.Bin"),
))]

TRUSTED_DIRS = [d.lower() for d in filter(None, (
    _env("SystemRoot"), _env("ProgramFiles"), _env("ProgramFiles(x86)"),
))]

SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "cmd.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
DOC_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
               "chrome.exe", "msedge.exe", "firefox.exe"}

# ---------- Authenticode via WinVerifyTrust ----------

TRUST_E_NOSIGNATURE = -2146762496  # 0x800B0100


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_byte * 8)]


class _FileInfo(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(_GUID))]


class _TrustData(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", wintypes.LPVOID),
                ("pSIPClientData", wintypes.LPVOID), ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                ("pFile", ctypes.POINTER(_FileInfo)), ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPWSTR),
                ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", wintypes.LPVOID)]


_ACTION = _GUID(0x00AAC56B, 0xCD44, 0x11D0,
                (ctypes.c_byte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
_sig_cache: dict[str, str] = {}

try:
    _wintrust = ctypes.WinDLL("wintrust")
except OSError:
    _wintrust = None


def signature_state(path: str) -> str:
    """'signed' | 'unsigned' | 'untrusted' | 'unknown'. Cached per path."""
    if not path or not _wintrust or not os.path.isfile(path):
        return "unknown"
    if path in _sig_cache:
        return _sig_cache[path]
    result = "unknown"
    try:
        info = _FileInfo(ctypes.sizeof(_FileInfo), path, None, None)
        data = _TrustData()
        data.cbStruct = ctypes.sizeof(_TrustData)
        data.dwUIChoice = 2          # WTD_UI_NONE
        data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
        data.dwUnionChoice = 1        # WTD_CHOICE_FILE
        data.pFile = ctypes.pointer(info)
        data.dwStateAction = 1        # WTD_STATEACTION_VERIFY
        data.dwProvFlags = 0x100      # WTD_SAFER_FLAG
        rc = _wintrust.WinVerifyTrust(None, ctypes.byref(_ACTION), ctypes.byref(data))
        data.dwStateAction = 2        # WTD_STATEACTION_CLOSE -- must run, frees state
        _wintrust.WinVerifyTrust(None, ctypes.byref(_ACTION), ctypes.byref(data))
        result = {0: "signed", TRUST_E_NOSIGNATURE: "unsigned"}.get(rc, "untrusted")
    except Exception:
        result = "unknown"
    if len(_sig_cache) > 2000:
        _sig_cache.clear()
    _sig_cache[path] = result
    return result


class ProcessWatcher(Poller):
    interval = 5.0

    def __init__(self, store, cfg, scanner=None):
        super().__init__(store, cfg)
        self.scanner = scanner
        self._seen: set[tuple[int, float]] = set()
        self._baselined = False

    def poll(self) -> None:
        live = set()
        fields = ["pid", "name", "exe", "cmdline", "ppid", "create_time"]
        for proc in psutil.process_iter(fields):
            try:
                info = proc.info
            except psutil.Error:
                continue
            key = (info["pid"], info["create_time"] or 0)
            live.add(key)
            if key in self._seen or not self._baselined:
                continue
            self._report(info)
        self._seen = live
        self._baselined = True  # first pass is the baseline, not 300 "new" processes

    def _report(self, info: dict) -> None:
        exe = info.get("exe") or ""
        name = info.get("name") or ""
        low = exe.lower()
        reasons = []

        if low and any(low.startswith(d) for d in SUSPICIOUS_DIRS):
            reasons.append("runs from a temp/downloads location")
        if name.count(".") > 1 and name.lower().endswith(tuple(
                e for e in (".exe", ".scr", ".com", ".bat"))):
            reasons.append("double extension in filename")

        trusted_location = low and any(low.startswith(d) for d in TRUSTED_DIRS)
        sig = "not checked"
        if low and (reasons or not trusted_location):
            sig = signature_state(exe)
            if sig in ("unsigned", "untrusted"):
                reasons.append(f"binary is {sig}")

        parent = ""
        try:
            parent = psutil.Process(info["ppid"]).name()
        except (psutil.Error, OSError):
            pass
        if parent.lower() in DOC_PARENTS and name.lower() in SCRIPT_HOSTS:
            reasons.append(f"script host spawned by {parent}")

        # Hand the executable to the ML scanner. Fire-and-forget: it hashes, checks the
        # cache and runs inference on its own thread, so this returns immediately.
        if self.scanner is not None and exe:
            self.scanner.submit(exe)

        if not reasons and not self.cfg.get("procs_log_all", True):
            return
        cmdline = " ".join(info.get("cmdline") or [])[:500]
        self.store.add_event(
            "procs", "suspicious" if reasons else "started",
            pid=info["pid"], process_name=name, process_path=exe or None,
            path=exe or None,
            detail={"cmdline": cmdline, "parent": parent, "signature": sig,
                    "reasons": reasons} if reasons else
                   {"cmdline": cmdline, "parent": parent},
        )
