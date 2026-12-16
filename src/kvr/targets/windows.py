"""Windows-Kernel-Target.

Platzhalter-Implementierung. Geplante Anbindung:

* **ioctl**: ``DeviceIoControl`` gegen einen Treiber-Symlink
  (``config.target.windows.driver_symlink``, z.B. ``\\\\.\\MyDriver``) via
  ``ctypes``/``pywin32``.
* **syscall**: direkte ``NtXxx``-Aufrufe (``ntdll``).

Crash-Erkennung ueber Bugcheck/BSOD (Kernel-Debugger ueber KD/WinDbg, serielles
oder Netzwerk-Debugging). Fuzzing MUSS in einer isolierten VM mit aktiviertem
Kernel-Debugging laufen. Optional lassen sich externe Fuzzer (WinAFL, kAFL)
anbinden statt die Schleife selbst zu implementieren.
"""

from __future__ import annotations

import logging

from kvr.targets.base import ExecResult, Target

log = logging.getLogger("kvr.target.windows")


class WindowsTarget(Target):
    os_name = "windows"

    def setup(self) -> None:
        self.interface = self.config.target.windows.interface
        self.symlink = self.config.target.windows.driver_symlink
        log.warning(
            "WindowsTarget ist ein Stub – interface=%s symlink=%s. "
            "Echte DeviceIoControl/NtXxx-Anbindung noch nicht implementiert.",
            self.interface,
            self.symlink,
        )

    def execute(self, payload: bytes) -> ExecResult:
        # TODO: DeviceIoControl/Syscall ausfuehren und Bugcheck/Debugger-Status
        #       auswerten. Bis dahin: kein Crash.
        return ExecResult(crashed=False, output="windows-stub")

    def describe(self) -> str:
        iface = getattr(self, "interface", self.config.target.windows.interface)
        return f"Windows-Kernel (interface={iface})"
