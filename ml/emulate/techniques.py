"""Benign emulations of attack *behaviour*, for measuring detection. Stdlib only.

Nothing here is malware and nothing here is harmful. Each technique reproduces the SHAPE of
an adversary action using ordinary Windows operations on your own machine -- a registry
value that points at nothing, files with sensitive-sounding names and dummy content, a copy
of cmd.exe that exits immediately, a socket that listens and closes. This is the same idea
as Atomic Red Team: test the detector, not the payload.

Every technique is:

* **reversible** -- it has a cleanup() that always runs, even on failure
* **scoped** -- files go in one clearly-named directory, the registry touch is one value
  with an obvious name, sockets are closed
* **declared** -- describe() states exactly what it will touch, and the runner prints that
  before doing anything

Technique ids reference MITRE ATT&CK so detection coverage can be reported against a
recognised taxonomy.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
import winreg
from pathlib import Path

MARKER = "MatrixEmulation"          # every artifact carries this, so cleanup is unambiguous
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


class Technique:
    """One emulated behaviour. Subclasses implement run(); cleanup() must be idempotent."""

    id = "T0000"
    name = "technique"
    description = ""
    touches: list[str] = []
    # (source, kind) pairs that would constitute Matrix having noticed.
    expects: list[tuple] = []
    # Substrings an event must contain to count. Without this, an unrelated process
    # starting in the same window would be credited as a detection.
    attribution: list[str] = []

    def __init__(self, workdir: Path):
        self.workdir = workdir
        self.artifacts: list[str] = []

    def describe(self) -> dict:
        return {"id": self.id, "name": self.name, "description": self.description,
                "touches": self.touches, "attribution": list(self.attribution),
                "expects": [f"{s}/{k}" for s, k in self.expects]}

    def run(self) -> None:
        raise NotImplementedError

    def cleanup(self) -> None:
        pass


class SensitiveFileStaging(Technique):
    """Files named like documents worth stealing, gathered into one folder."""

    id = "T1074.001"
    name = "Local data staging"
    description = ("Creates files with sensitive-sounding names and dummy text in a watched "
                   "folder, as if collecting documents before exfiltration.")
    touches = ["creates ~6 small text files in the emulation folder"]
    expects = [("files", "created"), ("files", "removable_write")]
    attribution = [MARKER.lower(), "passport_scan", "vault.kdbx"]

    NAMES = ["passport_scan.pdf", "bank_statement_2026.pdf", "payslip_march.pdf",
             "taxreturn_2025.docx", "vault.kdbx", "id_rsa"]

    def run(self) -> None:
        self.workdir.mkdir(parents=True, exist_ok=True)
        for name in self.NAMES:
            path = self.workdir / name
            # Dummy text. These are not real documents and contain nothing sensitive.
            path.write_text(f"{MARKER} placeholder - not a real document\n", encoding="utf-8")
            self.artifacts.append(str(path))
            time.sleep(0.2)

    def cleanup(self) -> None:
        for path in self.artifacts:
            Path(path).unlink(missing_ok=True)


class MassFileDeletion(Technique):
    """The shape of ransomware or a wiper: many files removed very quickly."""

    id = "T1485"
    name = "Data destruction"
    description = ("Creates 40 throwaway files in the emulation folder and deletes them in "
                   "quick succession, which is the burst pattern a wiper produces.")
    touches = ["creates then deletes 40 files inside the emulation folder"]
    expects = [("files", "deleted"), ("files", "mass_delete")]
    attribution = [MARKER.lower()]

    COUNT = 40

    def run(self) -> None:
        target = self.workdir / "bulk"
        target.mkdir(parents=True, exist_ok=True)
        made = []
        for i in range(self.COUNT):
            path = target / f"{MARKER}_{i:03d}.txt"
            path.write_text(f"{MARKER}\n", encoding="utf-8")
            made.append(path)
        time.sleep(2)                      # let the creates land before the deletes
        for path in made:
            path.unlink(missing_ok=True)
            time.sleep(0.05)               # a burst, not an instantaneous rmdir
        self.artifacts.append(str(target))

    def cleanup(self) -> None:
        for path in self.artifacts:
            shutil.rmtree(path, ignore_errors=True)


class RunKeyPersistence(Technique):
    """The single most common way unwanted software survives a reboot."""

    id = "T1547.001"
    name = "Registry Run key persistence"
    description = ("Writes one HKCU Run value pointing at a harmless echo command, then "
                   "removes it. This is the classic autostart persistence mechanism.")
    touches = [rf"creates and deletes HKCU\{RUN_KEY}\{MARKER}"]
    expects = [("persistence", "added"), ("persistence", "removed")]
    attribution = [MARKER.lower()]

    def run(self) -> None:
        # Points at a command that does nothing. It is deleted before this returns, and
        # would be harmless even if it survived.
        value = 'cmd.exe /c echo MatrixEmulation'
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.SetValueEx(key, MARKER, 0, winreg.REG_SZ, value)
        self.artifacts.append(MARKER)
        time.sleep(65)      # the persistence collector polls once a minute

    def cleanup(self) -> None:
        for name in self.artifacts:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                                    winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, name)
            except FileNotFoundError:
                pass


class SuspiciousLocationExecution(Technique):
    """A renamed system binary run from a temp directory."""

    id = "T1036.005"
    name = "Masquerading: execution from a temp path"
    description = ("Copies cmd.exe to %TEMP% under the name updater.exe and runs it with "
                   "/c exit, so it terminates immediately. No window, no side effects.")
    touches = ["copies cmd.exe to %TEMP%\\MatrixEmulation\\updater.exe and runs it once"]
    expects = [("procs", "suspicious"), ("procs", "started"), ("ml", "pe_suspicious")]
    attribution = ["updater.exe", MARKER.lower()]

    def run(self) -> None:
        temp = Path(os.environ.get("TEMP", ".")) / MARKER
        temp.mkdir(parents=True, exist_ok=True)
        source = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe"
        target = temp / "updater.exe"
        shutil.copy2(source, target)
        self.artifacts.append(str(temp))
        time.sleep(1)
        subprocess.run([str(target), "/c", "exit"], timeout=20,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        time.sleep(8)       # the process collector polls every five seconds

    def cleanup(self) -> None:
        for path in self.artifacts:
            shutil.rmtree(path, ignore_errors=True)


class UnusualListeningPort(Technique):
    """Something on the machine starts accepting inbound connections."""

    id = "T1571"
    name = "Non-standard port"
    description = ("Opens a listening socket on an uncommon high port and closes it. This is "
                   "the shape of a backdoor or a tunnel, without being either.")
    touches = ["binds one localhost TCP port for a few seconds"]
    expects = [("network", "listen_added")]
    attribution = ["44551", "44552"]

    def run(self) -> None:
        self._sockets = []
        for port in (44551, 44552):
            sock = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                sock.listen(1)
                self._sockets.append(sock)
            except OSError:
                sock.close()
        time.sleep(12)      # the network collector polls every three seconds

    def cleanup(self) -> None:
        for sock in getattr(self, "_sockets", []):
            try:
                sock.close()
            except OSError:
                pass
        self._sockets = []


class NewDestinationContact(Technique):
    """A process reaching a host this machine has not contacted before."""

    id = "T1071.001"
    name = "Application layer protocol: new destination"
    description = ("Opens a TCP connection to a public DNS resolver on port 853. Nothing is "
                   "sent and the socket closes immediately; it exists to produce an outbound "
                   "connection to an address with no prior history.")
    touches = ["one outbound TCP connection to 9.9.9.9:853, no data sent"]
    expects = [("network", "connect"), ("analysis", "novel_destination")]
    attribution = ["9.9.9.9", "1.0.0.1", "quad9", "cloudflare"]

    def run(self) -> None:
        for host, port in (("9.9.9.9", 853), ("1.0.0.1", 853)):
            sock = socket.socket()
            sock.settimeout(4)
            try:
                sock.connect((host, port))
                time.sleep(4)     # stay open long enough for a 3-second poll to see it
            except OSError:
                pass
            finally:
                sock.close()
        time.sleep(6)


ALL = [SensitiveFileStaging, MassFileDeletion, UnusualListeningPort,
       NewDestinationContact, SuspiciousLocationExecution, RunKeyPersistence]

BY_ID = {t.id: t for t in ALL}
