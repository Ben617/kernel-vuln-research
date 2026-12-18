"""Erkennung der auf dem Host verfuegbaren Virtualisierungs-Backends.

Geprueft werden KVM/QEMU, VirtualBox, VMware (Workstation/Fusion) und vSphere.
Die Erkennung ist ueber injizierbare Prober testbar: ``has_cmd`` (Programm im
PATH?), ``has_path`` (Geraet/Datei vorhanden?) und ``env`` (Umgebungsvariablen).
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass

HasCmd = Callable[[str], bool]
HasPath = Callable[[str], bool]

# Auto-Pick-Reihenfolge, wenn mehrere Backends verfuegbar sind.
_PRIORITY = ("kvm", "virtualbox", "vmware", "vsphere")


@dataclass
class Capability:
    """Verfuegbarkeit eines Backends auf dem Host."""

    name: str
    available: bool
    accelerated: bool = False   # Hardware-Beschleunigung nutzbar?
    details: str = ""


def _default_has_cmd(tool: str) -> bool:
    return shutil.which(tool) is not None


def detect_all(
    has_cmd: HasCmd = _default_has_cmd,
    has_path: HasPath = os.path.exists,
    env: Mapping[str, str] | None = None,
) -> dict[str, Capability]:
    """Alle unterstuetzten Backends pruefen."""
    env = env if env is not None else os.environ
    caps: dict[str, Capability] = {}

    # KVM/QEMU: qemu-system-x86_64 noetig; /dev/kvm = Hardware-Beschleunigung.
    qemu = has_cmd("qemu-system-x86_64")
    kvm_dev = has_path("/dev/kvm")
    caps["kvm"] = Capability(
        name="kvm",
        available=qemu,
        accelerated=qemu and kvm_dev,
        details=(
            "qemu-system-x86_64 fehlt" if not qemu
            else "mit /dev/kvm (beschleunigt)" if kvm_dev
            else "ohne /dev/kvm (nur Emulation – VT-x im BIOS + kvm-Modul noetig)"
        ),
    )

    # VirtualBox: VBoxManage; verwaltet die Beschleunigung selbst.
    vbox = has_cmd("VBoxManage")
    caps["virtualbox"] = Capability(
        name="virtualbox",
        available=vbox,
        accelerated=vbox,
        details="VBoxManage gefunden" if vbox else "VBoxManage fehlt",
    )

    # VMware Workstation/Fusion: vmrun.
    vmrun = has_cmd("vmrun")
    caps["vmware"] = Capability(
        name="vmware",
        available=vmrun,
        accelerated=vmrun,
        details="vmrun gefunden" if vmrun else "vmrun fehlt",
    )

    # vSphere: govc-CLI; braucht zudem einen erreichbaren Server (GOVC_URL).
    govc = has_cmd("govc")
    has_url = bool(env.get("GOVC_URL"))
    caps["vsphere"] = Capability(
        name="vsphere",
        available=govc and has_url,
        accelerated=govc and has_url,
        details=(
            "govc fehlt" if not govc
            else "GOVC_URL nicht gesetzt" if not has_url
            else "govc + GOVC_URL vorhanden"
        ),
    )
    return caps


def pick_backend(caps: Mapping[str, Capability]) -> str | None:
    """Bestes Backend waehlen: beschleunigte zuerst, sonst nach Prioritaet.

    Liefert ``None``, wenn keines verfuegbar ist.
    """
    accelerated = [n for n in _PRIORITY if n in caps and caps[n].accelerated]
    if accelerated:
        return accelerated[0]
    available = [n for n in _PRIORITY if n in caps and caps[n].available]
    return available[0] if available else None
