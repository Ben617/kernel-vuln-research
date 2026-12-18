"""Backend-Registry: Name -> Backend-Klasse."""

from __future__ import annotations

from virtualisation.backends.kvm import KvmBackend
from virtualisation.backends.virtualbox import VirtualBoxBackend
from virtualisation.backends.vmware import VmwareBackend
from virtualisation.backends.vsphere import VsphereBackend
from virtualisation.base import Backend, Runner, subprocess_runner

_REGISTRY: dict[str, type[Backend]] = {
    "kvm": KvmBackend,
    "virtualbox": VirtualBoxBackend,
    "vmware": VmwareBackend,
    "vsphere": VsphereBackend,
}


def backend_names() -> list[str]:
    return list(_REGISTRY)


def get_backend(name: str, runner: Runner = subprocess_runner) -> Backend:
    """Backend-Instanz zum Namen erzeugen."""
    try:
        cls = _REGISTRY[name]
    except KeyError:
        raise ValueError(
            f"Unbekanntes Backend: {name!r} (bekannt: {', '.join(_REGISTRY)})"
        ) from None
    return cls(runner=runner)


__all__ = [
    "KvmBackend",
    "VirtualBoxBackend",
    "VmwareBackend",
    "VsphereBackend",
    "backend_names",
    "get_backend",
]
