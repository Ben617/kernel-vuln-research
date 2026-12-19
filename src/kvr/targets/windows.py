"""Windows-Kernel-Target (reale Implementierung).

Unterstuetzte Interfaces (``config.target.windows.interface``):

* **ioctl** – ``DeviceIoControl`` gegen einen Treiber-Symlink
  (``driver_symlink``, z.B. ``\\\\.\\MyDriver``). IOCTL-Code aus einer
  Positivliste (``ioctl_codes``) oder aus den ersten 4 Payload-Bytes, Rest ist
  der Eingabepuffer.
* **syscall** – ruft ``Nt*``-Funktionen aus ``ntdll`` auf. Es werden NUR die in
  ``allowed_syscalls`` gelisteten Funktionsnamen mit gefuzzten Argumenten
  aufgerufen (Positivliste, Pflicht) – build-unabhaengig und sicherer als rohe
  Syscall-Nummern.

Crash-/Anomalie-Erkennung unter Windows (anders als Linux, wo ``/dev/kmsg``
sofort reagiert):

* **Hang** – jeder Aufruf laeuft mit Timeout in einem Worker-Thread; kehrt er
  nicht zurueck, gilt der Testfall als moeglicher Driver-Deadlock/DoS und wird
  als Fund gespeichert.
* **Bugcheck** – ``MinidumpWatcher`` erkennt neue ``*.dmp`` in
  ``C:\\Windows\\Minidump``. Ein echter Bugcheck startet die Maschine neu – fuer
  zuverlaessige Live-Erkennung in einer VM mit angehaengtem Kernel-Debugger
  (WinDbg/KD) fuzzen; der Watcher ist Best-Effort ueber Laeufe hinweg.

WICHTIG: nur in einer isolierten VM und nur gegen Treiber ausfuehren, fuer die
eine Autorisierung vorliegt. ``DeviceIoControl`` gegen einen verwundbaren
Treiber kann die gesamte Maschine zum Bugcheck bringen.
"""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kvr.targets.base import ExecResult, Target
from kvr.targets.linux import decode_syscall_args  # reine Funktion, plattformneutral

log = logging.getLogger("kvr.target.windows")

# ctypes' Windows-only Attribute (WinDLL/WinError/get_last_error) existieren in
# den Typ-Stubs nur unter Windows. Ueber dieses Any-Alias bleibt die Datei auch
# mit `mypy` auf Linux pruefbar, ohne plattformabhaengige `# type: ignore`.
_ct: Any = ctypes

# -- Win32-Konstanten ------------------------------------------------------
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE = ctypes.c_void_p(-1).value

# CTL_CODE-Bausteine (winioctl.h)
METHOD_BUFFERED = 0
METHOD_IN_DIRECT = 1
METHOD_OUT_DIRECT = 2
METHOD_NEITHER = 3
FILE_ANY_ACCESS = 0
FILE_READ_ACCESS = 1
FILE_WRITE_ACCESS = 2
FILE_DEVICE_UNKNOWN = 0x22


def ctl_code(
    device_type: int,
    function: int,
    method: int = METHOD_BUFFERED,
    access: int = FILE_ANY_ACCESS,
) -> int:
    """Das CTL_CODE-Makro des Windows-Headers nachbilden."""
    return (device_type << 16) | (access << 14) | (function << 2) | method


def derive_ioctl(payload: bytes, codes: list[int]) -> tuple[int, bytes]:
    """IOCTL-Code und Eingabepuffer aus dem Payload bestimmen."""
    if codes:
        sel = payload[0] if payload else 0
        return codes[sel % len(codes)], bytes(payload)
    if len(payload) >= 4:
        return int.from_bytes(payload[:4], "little"), bytes(payload[4:])
    return 0, bytes(payload)


# -- Bugcheck-Erkennung auf der seriellen Konsole -------------------------
# Signaturen eines Windows-Bugchecks (BSOD), wie sie auf COM1 landen, wenn der
# Gast mit Kernel-Serial-Debugging laeuft (bcdedit /set debug on,
# /dbgsettings serial). Gegenstueck zu linux._CRASH_SIGNATURES.
_BUGCHECK_SIGNATURES = (
    "*** fatal system error",
    "*** stop:",
    "bugcheck",
    "kmode_exception_not_handled",
    "kernel_security_check_failure",
    "driver_overran_stack_buffer",
    "page_fault_in_nonpaged_area",
    "system_service_exception",
    " irql_not_less_or_equal",
    "driver_verifier_detected_violation",
    "attempted_write_to_readonly_memory",
    "pool_corruption",
)


def _normalize_bugcheck(block: str) -> str:
    """Adressen/Zahlen entfernen, damit identische Bugchecks zusammenfallen."""
    import re

    return re.sub(r"0x[0-9a-fA-F]+|\d+", "#", block)


def extract_bugchecks(serial_log: str, *, max_reports: int = 10,
                      max_lines: int = 40) -> list[str]:
    """Windows-Bugcheck-Bloecke aus einem seriellen Konsolen-Log ziehen.

    Pendant zu :func:`kvr.targets.linux.extract_crash_reports`: findet mehrere
    BSOD-Bloecke (ab der Signaturzeile, inkl. Folgezeilen bis ``max_lines``) und
    fasst wiederholte identische Bugchecks (normalisiert) zusammen. Reine
    Textfunktion fuer die Host-Auswertung – braucht kein Windows.
    """
    lines = serial_log.splitlines()
    reports: list[str] = []
    seen: set[str] = set()
    i = 0
    while i < len(lines) and len(reports) < max_reports:
        if any(sig in lines[i].lower() for sig in _BUGCHECK_SIGNATURES):
            block = "\n".join(lines[i : i + max_lines]).strip()
            key = _normalize_bugcheck(block)[:600]
            if key not in seen:
                seen.add(key)
                reports.append(block)
            i += max_lines
        else:
            i += 1
    return reports


def run_with_timeout(fn: Callable[[], str], timeout: float) -> str:
    """`fn` in einem Worker-Thread ausfuehren; TimeoutError bei Ueberschreitung.

    Ein haengender Aufruf steckt ggf. im Kernel fest – der Daemon-Thread bleibt
    dann liegen (akzeptabel: ein Driver-Deadlock beendet den Lauf ohnehin).
    """
    if not timeout:
        return fn()

    box: dict[str, object] = {}

    def worker() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - an den Aufrufer weiterreichen
            box["error"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError("Testfall ueberschritt das Timeout")
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return str(box.get("value", ""))


class MinidumpWatcher:
    """Erkennt neue Minidumps (Bugcheck) relativ zu einem Ausgangszustand."""

    def __init__(self, directory: str) -> None:
        self.dir = Path(directory)
        self.baseline: set[str] = set()

    def _list(self) -> set[str]:
        try:
            return {p.name for p in self.dir.glob("*.dmp")}
        except OSError:
            return set()

    def snapshot(self) -> None:
        self.baseline = self._list()

    def new_dumps(self) -> list[str]:
        return sorted(self._list() - self.baseline)


class WindowsTarget(Target):
    os_name = "windows"

    def setup(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError(
                "WindowsTarget laeuft nur unter Windows (am besten in einer isolierten VM). "
                f"Aktuelle Plattform: {sys.platform}. Fuer Trockenlaeufe '--os stub' nutzen."
            )

        wc = self.config.target.windows
        self.interface: str = wc.interface
        self.symlink: str | None = wc.driver_symlink
        self.ioctl_codes: list[int] = list(wc.ioctl_codes or [])
        self.out_size: int = int(wc.out_size)
        self.allowed_syscalls: list[str] = list(wc.allowed_syscalls or [])
        self.timeout_s: float = float(self.config.fuzzing.timeout_s)

        self._handle: int | None = None
        self._k32: Any = None
        self._ntdll: Any = None

        self._watcher: MinidumpWatcher | None = None
        if wc.watch_minidumps:
            self._watcher = MinidumpWatcher(wc.minidump_dir)
            self._watcher.snapshot()

        # Coverage (kein KCOV unter Windows): optional aus WinAFL/drcov-Dateien.
        self._cov: Any = None
        if self.config.fuzzing.coverage and wc.coverage_backend == "winafl":
            from kvr.targets._winafl import DrcovCoverage

            self._cov = DrcovCoverage(wc.coverage_dir, wc.coverage_module)
            self.has_coverage = True
            log.info(
                "Windows-Coverage via WinAFL/drcov aus %s (Modul=%s)",
                wc.coverage_dir, wc.coverage_module or "alle",
            )
        elif self.config.fuzzing.coverage and wc.coverage_backend == "kafl":
            log.warning(
                "coverage_backend=kafl wird extern (Intel PT/kAFL) getraced; "
                "kvr liest hier keine Coverage ein (siehe README)."
            )

        if self.interface == "ioctl":
            if not self.symlink:
                raise RuntimeError(
                    "interface=ioctl benoetigt 'target.windows.driver_symlink' "
                    r"(z.B. \\.\MyDriver)."
                )
            self._k32 = _ct.WinDLL("kernel32", use_last_error=True)
            self._configure_k32()
            self._open_device()
        elif self.interface == "syscall":
            self._ntdll = _ct.WinDLL("ntdll", use_last_error=True)
            if not self.allowed_syscalls:
                raise RuntimeError(
                    "interface=syscall erfordert die Positivliste "
                    "'target.windows.allowed_syscalls' (ntdll-Nt*-Namen)."
                )
        else:  # pragma: no cover - durch Config-Literal abgesichert
            raise RuntimeError(f"Unbekanntes Windows-Interface: {self.interface}")

        log.info(
            "WindowsTarget bereit: interface=%s symlink=%s minidump=%s",
            self.interface,
            self.symlink,
            self._watcher is not None,
        )

    def _configure_k32(self) -> None:
        c = ctypes
        self._k32.CreateFileW.argtypes = [
            c.c_wchar_p, c.c_uint32, c.c_uint32, c.c_void_p,
            c.c_uint32, c.c_uint32, c.c_void_p,
        ]
        self._k32.CreateFileW.restype = c.c_void_p
        self._k32.DeviceIoControl.argtypes = [
            c.c_void_p, c.c_uint32, c.c_void_p, c.c_uint32,
            c.c_void_p, c.c_uint32, c.POINTER(c.c_uint32), c.c_void_p,
        ]
        self._k32.DeviceIoControl.restype = c.c_int
        self._k32.CloseHandle.argtypes = [c.c_void_p]
        self._k32.CloseHandle.restype = c.c_int

    def _open_device(self) -> None:
        handle = self._k32.CreateFileW(
            self.symlink,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle in (None, 0, _INVALID_HANDLE):
            err = _ct.get_last_error()
            raise RuntimeError(
                f"CreateFileW({self.symlink}) fehlgeschlagen: WinError {err}. "
                "Treiber geladen? Als Administrator ausfuehren?"
            )
        self._handle = handle

    def teardown(self) -> None:
        if self._handle not in (None, 0, _INVALID_HANDLE) and self._k32 is not None:
            try:
                self._k32.CloseHandle(self._handle)
            except OSError:
                pass
        self._handle = None

    def execute(self, payload: bytes) -> ExecResult:
        timed_out = False
        output = ""
        try:
            if self.interface == "ioctl":
                output = run_with_timeout(lambda: self._do_ioctl(payload), self.timeout_s)
            else:
                output = run_with_timeout(lambda: self._do_syscall(payload), self.timeout_s)
        except TimeoutError:
            timed_out = True
            output = "timeout (moeglicher Driver-Deadlock/DoS)"
        except OSError as exc:
            # Rueckgabefehler sind der Normalfall, KEIN Crash.
            output = f"winerror={getattr(exc, 'winerror', exc.errno)}"

        coverage = self._cov.collect() if self._cov is not None else None

        new_dumps = self._watcher.new_dumps() if self._watcher is not None else []
        if new_dumps:
            return ExecResult(
                crashed=True,
                timed_out=timed_out,
                output=f"Bugcheck – neuer Minidump: {new_dumps[-1]}",
                artifacts={"minidumps": new_dumps, "last_call": output},
                coverage=coverage,
            )
        if timed_out:
            # Hang als Fund festhalten (DoS-Kandidat), Repro bleibt erhalten.
            return ExecResult(crashed=True, timed_out=True, output=output, coverage=coverage)
        return ExecResult(crashed=False, timed_out=False, output=output, coverage=coverage)

    def describe(self) -> str:
        iface = getattr(self, "interface", self.config.target.windows.interface)
        sym = getattr(self, "symlink", self.config.target.windows.driver_symlink)
        return f"Windows-Kernel (interface={iface}, symlink={sym})"

    def seed_inputs(self) -> list[bytes]:
        return [b"\x00" * 8, b"\xff" * 16, bytes(range(32)), b""]

    def dictionary_tokens(self) -> list[bytes]:
        # Konfigurierte IOCTL-Codes als 4-Byte-LE-Tokens.
        return [c.to_bytes(4, "little") for c in self.config.target.windows.ioctl_codes]

    # -- Interface-Implementierungen --------------------------------------
    def _do_ioctl(self, payload: bytes) -> str:
        code, data = derive_ioctl(payload, self.ioctl_codes)
        inbuf = (ctypes.c_char * len(data)).from_buffer_copy(data) if data else None
        outbuf = ctypes.create_string_buffer(self.out_size)
        returned = ctypes.c_uint32(0)
        ok = self._k32.DeviceIoControl(
            self._handle, code, inbuf, len(data),
            outbuf, len(outbuf), ctypes.byref(returned), None,
        )
        if not ok:
            raise _ct.WinError(_ct.get_last_error())
        return f"ioctl code=0x{code:x} inlen={len(data)} ret={returned.value}"

    def _do_syscall(self, payload: bytes) -> str:
        assert self._ntdll is not None
        sel = payload[0] if payload else 0
        name = self.allowed_syscalls[sel % len(self.allowed_syscalls)]
        fn = getattr(self._ntdll, name)
        args = decode_syscall_args(payload[1:])
        status = fn(*[ctypes.c_size_t(a) for a in args])
        return f"{name} status=0x{status & 0xFFFFFFFF:08x}"
