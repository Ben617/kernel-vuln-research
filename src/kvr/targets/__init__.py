"""Target-Abstraktion und Fabrik."""

from __future__ import annotations

from kvr.targets.base import StubTarget, Target
from kvr.targets.demo import DemoVulnTarget
from kvr.targets.linux import LinuxTarget
from kvr.targets.windows import WindowsTarget

_REGISTRY: dict[str, type[Target]] = {
    "linux": LinuxTarget,
    "windows": WindowsTarget,
    "stub": StubTarget,
    "demo": DemoVulnTarget,
}


def available_targets() -> list[str]:
    """Namen aller registrierten Targets."""
    return sorted(_REGISTRY)


def create_target(os_name: str, config) -> Target:
    """Target anhand des OS-Namens erzeugen."""
    key = os_name.lower()
    if key not in _REGISTRY:
        raise ValueError(
            f"Unbekanntes Target '{os_name}'. Verfuegbar: {', '.join(available_targets())}"
        )
    return _REGISTRY[key](config)


__all__ = [
    "DemoVulnTarget",
    "LinuxTarget",
    "StubTarget",
    "Target",
    "WindowsTarget",
    "available_targets",
    "create_target",
]
