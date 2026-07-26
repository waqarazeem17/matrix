"""Optional Sysmon mode: process-attributed file, network and process events.

Matrix works without this. When Sysmon is installed, this collector adds the one thing
userland polling cannot give you -- which process did it -- which also upgrades the
upload correlation in rules.Correlator from timing-only to a pid match.

Requires: Sysmon installed (admin, once) AND Matrix able to read the channel, meaning
either run elevated or add your account to the local 'Event Log Readers' group.
Sysmon events are complementary to the other collectors, not duplicates: Sysmon has no
'file modified' event, and watchdog has no process attribution.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from . import Poller

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# Only the events sysmon-config.xml enables. Anything else is ignored.
KINDS = {
    1: "process_create",
    3: "network_connect",
    11: "file_create",
    22: "dns_query",
    23: "file_delete",
}

try:
    import win32evtlog
except ImportError:
    win32evtlog = None


def available() -> tuple[bool, str]:
    if not win32evtlog:
        return False, "pywin32 not installed"
    try:
        win32evtlog.EvtQuery(CHANNEL, win32evtlog.EvtQueryChannelPath, "*", None)
        return True, "ok"
    except Exception as exc:
        return False, str(exc)


def _fields(xml: str) -> tuple[int, int, dict[str, str]]:
    root = ET.fromstring(xml)
    system = root.find(f"{NS}System")
    event_id = int(system.findtext(f"{NS}EventID", "0"))
    record_id = int(system.findtext(f"{NS}EventRecordID", "0"))
    data = {
        d.get("Name"): (d.text or "")
        for d in root.iter(f"{NS}Data") if d.get("Name")
    }
    return event_id, record_id, data


class SysmonWatcher(Poller):
    interval = 5.0

    def __init__(self, store, cfg):
        super().__init__(store, cfg)
        self.enabled, self.reason = available()
        self.last_record = int(store.get_meta("sysmon_record", 0))

    def poll(self) -> None:
        if not self.enabled:
            self.stop()
            return
        query = f"*[System[EventRecordID > {self.last_record}]]"
        handle = win32evtlog.EvtQuery(
            CHANNEL, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
            query, None)
        high = self.last_record
        while True:
            # pywin32 raises ERROR_NO_MORE_ITEMS (259) at the end of the result set rather
            # than returning an empty list, and that is the normal exit, not a failure.
            try:
                events = win32evtlog.EvtNext(handle, 100, 200, 0)
            except Exception as exc:
                if getattr(exc, "winerror", None) in (259, 1454):
                    break
                raise
            if not events:
                break
            for evt in events:
                xml = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
                try:
                    event_id, record_id, data = _fields(xml)
                except ET.ParseError:
                    continue
                high = max(high, record_id)
                kind = KINDS.get(event_id)
                if kind:
                    self._emit(kind, data)
        if high != self.last_record:
            self.last_record = high
            self.store.set_meta("sysmon_record", high)

    def _emit(self, kind: str, d: dict) -> None:
        pid = d.get("ProcessId") or ""
        common = dict(
            pid=int(pid) if pid.isdigit() else None,
            process_name=(d.get("Image") or "").rsplit("\\", 1)[-1] or None,
            process_path=d.get("Image") or None,
        )
        port = d.get("DestinationPort") or ""
        self.store.add_event(
            "sysmon", kind,
            path=d.get("TargetFilename") or d.get("Image") or None,
            dest_ip=d.get("DestinationIp") or None,
            dest_host=d.get("DestinationHostname") or d.get("QueryName") or None,
            dest_port=int(port) if port.isdigit() else None,
            detail={k: v for k, v in (
                ("cmdline", d.get("CommandLine")),
                ("parent", d.get("ParentImage")),
                ("user", d.get("User")),
                ("proto", d.get("Protocol")),
                ("answers", d.get("QueryResults")),
            ) if v},
            **common,
        )
