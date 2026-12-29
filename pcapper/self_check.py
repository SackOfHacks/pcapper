"""What pcapper is built on, whether it is there, and what it is for
(--self-check)."""

from __future__ import annotations

import importlib
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from importlib import metadata, resources
from typing import Optional

from . import decryption, suricata

_DATA_FILES = ("attack_techniques.json", "bacnet_vendors.json", "enip_mappings.json", "siemens_mappings.json")


@dataclass(frozen=True)
class Part:
    name: str
    serves: str  # what doesn't work without it
    version: str = ""
    fault: str = ""
    needed: bool = False  # nothing works without it


def _package(name: str, serves: str, needed: bool = False) -> Part:
    try:
        importlib.import_module(name)
    except Exception as exc:  # noqa: BLE001 - whatever a broken installation raises
        return Part(name, serves, fault="not installed" if isinstance(exc, ModuleNotFoundError) else f"{type(exc).__name__}: {exc}", needed=needed)
    try:
        version = metadata.version(name)
    except metadata.PackageNotFoundError:
        version = ""
    return Part(name, serves, version, needed=needed)


def _program(name: str, path: Optional[str], option: str, serves: str) -> Part:
    if not path:
        return Part(name, serves, fault="not found")
    try:
        run = subprocess.run([path, option], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return Part(name, serves, fault=f"does not run: {type(exc).__name__}")
    found = re.search(r"\d+(?:\.\d+)+\S*", run.stdout or run.stderr or "")
    return Part(name, serves, found[0].rstrip(".,)") if found else "", "" if found else "does not run")


def _capture_library() -> Part:
    serves = "--bpf"
    try:
        from scapy.config import conf

        if getattr(conf, "use_pcap", False):
            return Part("libpcap", serves, "Npcap" if platform.system() == "Windows" else "")
    except Exception as exc:  # noqa: BLE001
        return Part("libpcap", serves, fault=f"{type(exc).__name__}: {exc}")
    return Part("libpcap", serves, "" if shutil.which("tcpdump") else "", "" if shutil.which("tcpdump") else "not found")


def _data() -> Part:
    missing = [name for name in _DATA_FILES if not (resources.files("pcapper") / name).is_file()]
    return Part("data files", "names of devices, makers and techniques", f"{len(_DATA_FILES)} files", f"missing: {', '.join(missing)}" if missing else "")


def parts() -> list[Part]:
    return [
        _package("scapy", "reading captures", needed=True),
        _package("cryptography", "--certificates, what QUIC and SNMPv3 say in the open"),
        _package("geoip2", "--ips with a MaxMind database"),
        _data(),
        _capture_library(),
        _program("tshark", decryption._tshark_path(), "--version", "--decrypt"),
        _program("suricata", suricata._binary(), "-V", "--suricata"),
    ]
