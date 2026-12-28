"""
ingest/iot23_devices.py — what a "device" is on the real (IoT-23) track.

WHY THIS MODULE EXISTS (revision R1, review item P0-3)
    The bundle adapter used to identify devices with ``identify_devices``'
    fallback: every address for which Python's ``ipaddress.is_private`` is true.
    That predicate is much wider than "a host on the lab LAN". It is also true
    for 0.0.0.0/8, 240.0.0.0/4, 255.255.255.255, 192.0.2.0/24, 198.18.0.0/15,
    169.254.0.0/16, ``::`` and fe80::/10. On CTU-IoT-Malware-Capture-7-1 the
    Mirai sample's scan and backscatter traffic touches thousands of such
    addresses, and each became a one-window "device": 4,814 of the 4,854
    devices of the original real-track total. They are not IoT devices.

THE UNITS DEFINED HERE
    documented  The monitored IoT device(s) named in the capture's own IoT-23
                README ("Infected device: ...", "Infected host: ...", or
                "IP address: ..." for the honeypot captures). This is the
                corrected unit used for the revision's real-track numbers. It is
                read from the README shipped in the local dataset folder; nothing
                is looked up online.
    local       Every strict RFC 1918 address (10/8, 172.16/12, 192.168/16) seen
                in the capture. Keeps other LAN hosts and the router, which the
                documented unit drops; reported as a sensitivity only.
    auto        The original rule (``iot23.identify_devices`` fallback), kept so
                the old totals can be reproduced for comparison.

THE PRODUCT (UPLOAD) PATH (revision round 2, review item R3-NEW-1)
    ``api.pipeline.run_pipeline`` resolves the device scope in this order: an
    explicit device list (argument or ``product.device_ips`` in the config);
    else, if the scenario id or file name names an IoT-23 scenario whose local
    README documents a device, that address (``documented_for_upload``); else
    the adapters' own fallback, which is strict RFC 1918 on the product path
    (``iot23.identify_devices(..., fallback="rfc1918")``), never is_private.

CONTAINMENT
    Reads one local text file. No network access.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

UNIT_DOCUMENTED = "documented"
UNIT_LOCAL = "local"
UNIT_AUTO = "auto"
DEVICE_UNITS = (UNIT_DOCUMENTED, UNIT_LOCAL, UNIT_AUTO)

_RFC1918 = tuple(ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

_ADDR = r"([0-9A-Fa-f:.]+)"
_DEVICE_LINE = re.compile(
    r"^[\s\-*]*(Infected\s+device|Infected\s+host|IP\s+address)\s*:\s*" + _ADDR,
    re.IGNORECASE | re.MULTILINE)
_GW_LINE = re.compile(r"^[\s\-*]*Default\s+GW\s*:\s*" + _ADDR,
                      re.IGNORECASE | re.MULTILINE)
_FAMILY_LINE = re.compile(
    r"^[\s\-*]*Probable\s+(?:Malware\s+)?Name\s*:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE)
_MODEL_LINE = re.compile(r"^[\s\-*#]*(?:Device|Model|Origin\s+device)\s*:\s*(.+?)\s*$",
                         re.IGNORECASE | re.MULTILINE)


class DeviceUnitError(ValueError):
    """The requested device unit cannot be applied to this capture."""


@dataclass
class DocumentedDevices:
    """What a capture's README says about its monitored device."""

    readme: str | None
    device_ips: list[str] = field(default_factory=list)
    default_gateway: str | None = None
    family: str | None = None          # malware family, or None for benign
    device_model: str | None = None
    evidence: list[str] = field(default_factory=list)   # the matched lines

    def as_dict(self) -> dict:
        return {"readme": self.readme, "device_ips": list(self.device_ips),
                "default_gateway": self.default_gateway,
                "family": self.family, "device_model": self.device_model,
                "evidence": list(self.evidence)}


def _valid_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip().rstrip(".")))
    except ValueError:
        return None


def parse_readme(text: str) -> DocumentedDevices:
    """Extract the documented device address(es) from IoT-23 README text."""
    out = DocumentedDevices(readme=None)
    for m in _DEVICE_LINE.finditer(text):
        ip = _valid_ip(m.group(2))
        if ip and ip not in out.device_ips:
            out.device_ips.append(ip)
            out.evidence.append(m.group(0).strip())
    gw = _GW_LINE.search(text)
    if gw:
        out.default_gateway = _valid_ip(gw.group(1))
    fam = _FAMILY_LINE.search(text)
    if fam:
        out.family = fam.group(1).strip()
    model = _MODEL_LINE.search(text)
    if model:
        out.device_model = model.group(1).strip()
    return out


def documented_devices(scenario_dir: str | Path) -> DocumentedDevices:
    """Read ``README.md`` in an IoT-23 scenario folder. Missing -> empty."""
    d = Path(scenario_dir)
    readme = d / "README.md"
    if not readme.exists():
        return DocumentedDevices(readme=None)
    doc = parse_readme(readme.read_text(encoding="utf-8", errors="replace"))
    doc.readme = str(readme)
    return doc


def is_rfc1918(addr: str) -> bool:
    """True only for 10/8, 172.16/12 and 192.168/16 (IPv4)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in n for n in _RFC1918)


def local_hosts(addresses) -> list[str]:
    """The strict-RFC-1918 subset of an iterable of address strings."""
    return sorted({str(a) for a in addresses if is_rfc1918(str(a))})


# ---------------------------------------------------------------------------
# Product (upload) path: recognising an IoT-23 scenario (revision round 2,
# review item R3-NEW-1)
# ---------------------------------------------------------------------------
# An IoT-23 scenario folder name, e.g. CTU-IoT-Malware-Capture-34-1 or
# CTU-Honeypot-Capture-5-1. Matched in the analyst's scenario id or the
# uploaded file's name; nothing is inferred from traffic content.
IOT23_SCENARIO_RE = re.compile(
    r"CTU-(?:IoT-Malware|Honeypot)-Capture-\d+-\d+", re.IGNORECASE)


def recognise_iot23_scenario(*names: str | None) -> str | None:
    """The first IoT-23 scenario name found in ``names``, else None.

    The match is canonicalised to the dataset's own spelling (``CTU-`` prefix,
    ``IoT-Malware`` / ``Honeypot``), so the README can be found on a
    case-sensitive filesystem as well.
    """
    for name in names:
        if not name:
            continue
        m = IOT23_SCENARIO_RE.search(str(name))
        if m:
            text = m.group(0)
            kind = "IoT-Malware" if "malware" in text.lower() else "Honeypot"
            tail = re.search(r"Capture-(\d+-\d+)$", text, re.IGNORECASE).group(1)
            return f"CTU-{kind}-Capture-{tail}"
    return None


def documented_for_upload(scenario_root: str | Path | None,
                          *names: str | None) -> DocumentedDevices | None:
    """Documented device(s) for an upload, if it names an IoT-23 scenario.

    Returns None unless (i) a scenario name is recognised in ``names`` and
    (ii) that scenario's README under the local ``scenario_root`` names at
    least one device address. Reads one local file; no network access.
    """
    if not scenario_root:
        return None
    scenario = recognise_iot23_scenario(*names)
    if scenario is None:
        return None
    doc = documented_devices(Path(scenario_root) / scenario)
    if not doc.device_ips:
        return None
    return doc
