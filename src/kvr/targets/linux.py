"""Linux-Kernel-Target (reale Implementierung).

Unterstuetzte Interfaces (``config.target.linux.interface``):

* **ioctl**  – ``ioctl(2)`` gegen ein Geraet (``device``). request-Code kommt aus
  einer Positivliste (``ioctl_requests``) oder aus den ersten 4 Payload-Bytes,
  der Rest ist der Argumentpuffer.
* **syscall** – direkte Syscalls via ``libc.syscall``. Es werden NUR die in
  ``allowed_syscalls`` gelisteten Nummern aufgerufen (Positivliste, Pflicht).
* **procfs** – schreibt den Payload in einen ``/proc``- bzw. ``/sys``-Pfad
  (``device``).

Crash-Erkennung erfolgt ueber ``/dev/kmsg``: vor jedem Testfall wird der
Ringpuffer geleert, danach auf KASAN/BUG/Oops/Panic-Signaturen geprueft. Ein
``errno``-Rueckgabefehler (EINVAL/ENOTTY/EFAULT ...) ist der NORMALFALL und kein
Crash.

WICHTIG: nur in einer isolierten, moeglichst ruhigen VM ausfuehren – ein echter
Kernel-Bug kann das gesamte System zum Absturz bringen, und fremde kmsg-Eintraege
koennen sonst Fehlalarme ausloesen. ``/dev/kmsg`` ist meist nur als root lesbar.
"""

from __future__ import annotations

import ctypes
import errno
import logging
import os
import sys
from typing import Any

from kvr.targets.base import ExecResult, Target

log = logging.getLogger("kvr.target.linux")

# Textsignaturen im Kernel-Log, die auf einen Fehlerzustand hindeuten.
_CRASH_SIGNATURES = (
    "kasan:",
    "ubsan:",
    "kfence:",
    "kmsan:",
    "bug:",
    "kernel bug at",
    "oops:",
    "general protection fault",
    "unable to handle kernel",
    "null pointer dereference",
    "kernel panic",
    "out-of-bounds",
    "use-after-free",
    "double free",
    "refcount_t:",
    "soft lockup",
    "hard lockup",
    "rcu stall",
    "warning:",
)


def scan_for_crash(kernel_log: str) -> str | None:
    """Kernel-Log auf Crash-Signaturen pruefen.

    Gibt den Kontext um den ersten Treffer zurueck oder ``None``. Reine
    Textfunktion – plattformunabhaengig und damit gut testbar.
    """
    low = kernel_log.lower()
    for sig in _CRASH_SIGNATURES:
        idx = low.find(sig)
        if idx != -1:
            start = max(0, idx - 40)
            return kernel_log[start : start + 400].strip()
    return None


def decode_syscall_args(data: bytes) -> list[int]:
    """Payload in bis zu 6 vorzeichenlose 64-bit-Argumente zerlegen."""
    args: list[int] = []
    for i in range(6):
        chunk = data[i * 8 : (i + 1) * 8].ljust(8, b"\x00")
        value = int.from_bytes(chunk, "little", signed=False)
        # In den Wertebereich von c_long (signed 64-bit) bringen.
        args.append(value & ((1 << 63) - 1))
    return args


class _Timeout:
    """Kontextmanager: bricht einen Aufruf per SIGALRM nach `seconds` ab.

    Funktioniert nur im Haupt-Thread unter Unix; andernfalls No-Op.
    """

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._armed = False
        # Vorheriger SIGALRM-Handler (Rueckgabe von signal.signal); Typ ist der
        # plattformabhaengige _HANDLER-Union -> Any genuegt hier.
        self._old: Any = None

    def __enter__(self) -> _Timeout:
        import signal

        if self.seconds and hasattr(signal, "setitimer"):
            self._old = signal.signal(signal.SIGALRM, self._on_alarm)
            signal.setitimer(signal.ITIMER_REAL, self.seconds)
            self._armed = True
        return self

    def __exit__(self, *exc) -> None:
        if self._armed:
            import signal

            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self._old)
            self._armed = False

    @staticmethod
    def _on_alarm(signum, frame) -> None:
        raise TimeoutError("Testfall ueberschritt das Timeout")


class KmsgMonitor:
    """Liest ``/dev/kmsg`` nicht-blockierend ab dem aktuellen Ende."""

    def __init__(self) -> None:
        self.fd = -1

    def open(self) -> bool:
        try:
            self.fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
            os.lseek(self.fd, 0, os.SEEK_END)  # nur neue Meldungen
            return True
        except OSError as exc:
            log.warning(
                "/dev/kmsg nicht lesbar (%s) – Crash-Erkennung eingeschraenkt. "
                "Als root in einer VM ausfuehren.",
                exc,
            )
            self.fd = -1
            return False

    def drain(self) -> str:
        """Alle aktuell verfuegbaren Zeilen lesen und den Nutztext zurueckgeben."""
        if self.fd < 0:
            return ""
        chunks: list[str] = []
        for _ in range(10_000):  # Sicherheitslimit gegen Endlosschleifen
            try:
                data = os.read(self.fd, 8192)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno == errno.EPIPE:
                    # Ringpuffer uebergelaufen – Kernel springt zum naechsten
                    # Datensatz, also einfach weiterlesen.
                    continue
                break
            if not data:
                break
            chunks.append(data.decode("utf-8", "replace"))
        # Zeilenformat von /dev/kmsg: "prio,seq,ts,flag;nachricht"
        lines = [raw.split(";", 1)[-1] for raw in "".join(chunks).splitlines()]
        return "\n".join(lines)

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


class LinuxTarget(Target):
    os_name = "linux"

    def setup(self) -> None:
        if not sys.platform.startswith("linux"):
            raise RuntimeError(
                "LinuxTarget laeuft nur unter Linux (am besten in einer isolierten VM). "
                f"Aktuelle Plattform: {sys.platform}. Fuer Trockenlaeufe '--os stub' nutzen."
            )

        lc = self.config.target.linux
        self.interface: str = lc.interface
        self.device: str | None = lc.device
        self.ioctl_requests: list[int] = list(lc.ioctl_requests or [])
        self.allowed_syscalls: list[int] = list(lc.allowed_syscalls or [])
        self.timeout_s: float = float(self.config.fuzzing.timeout_s)

        self._fd: int = -1
        self._libc: ctypes.CDLL | None = None
        self._kcov = None
        self._kmsg = KmsgMonitor()
        if lc.kmsg:
            self._kmsg.open()

        if self.config.fuzzing.coverage:
            from kvr.targets._kcov import KcovTracer

            tracer = KcovTracer(cover_size=self.config.fuzzing.kcov_size)
            if tracer.open():
                tracer.enable()  # Tracing fuer DIESEN (Ausfuehr-)Thread
                self._kcov = tracer
                self.has_coverage = True
                log.info("KCOV aktiv (cover_size=%d)", self.config.fuzzing.kcov_size)

        if self.interface in ("ioctl", "procfs"):
            if not self.device:
                raise RuntimeError(
                    f"interface={self.interface} benoetigt 'target.linux.device' "
                    "(z.B. /dev/foo bzw. /proc/sys/...)."
                )
            flags = os.O_RDWR | os.O_NONBLOCK if self.interface == "ioctl" else os.O_WRONLY
            try:
                self._fd = os.open(self.device, flags)
            except OSError as exc:
                raise RuntimeError(f"Konnte {self.device} nicht oeffnen: {exc}") from exc
        elif self.interface == "syscall":
            self._libc = ctypes.CDLL(None, use_errno=True)
            if not self.allowed_syscalls:
                raise RuntimeError(
                    "interface=syscall erfordert die Positivliste "
                    "'target.linux.allowed_syscalls'. Aus Sicherheitsgruenden werden "
                    "keine beliebigen Syscalls aufgerufen."
                )
        else:  # pragma: no cover - durch Config-Literal abgesichert
            raise RuntimeError(f"Unbekanntes Linux-Interface: {self.interface}")

        log.info(
            "LinuxTarget bereit: interface=%s device=%s kmsg=%s",
            self.interface,
            self.device,
            self._kmsg.fd >= 0,
        )

    def teardown(self) -> None:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1
        if self._kcov is not None:
            self._kcov.close()
        self._kmsg.close()

    def execute(self, payload: bytes) -> ExecResult:
        self._kmsg.drain()  # alte/fremde Meldungen vor dem Testfall verwerfen
        if self._kcov is not None:
            self._kcov.reset()
        timed_out = False
        output = ""
        try:
            with _Timeout(self.timeout_s):
                if self.interface == "ioctl":
                    output = self._do_ioctl(payload)
                elif self.interface == "procfs":
                    output = self._do_procfs(payload)
                else:
                    output = self._do_syscall(payload)
        except TimeoutError:
            timed_out = True
            output = "timeout"
        except OSError as exc:
            # Rueckgabefehler sind der Normalfall, KEIN Crash.
            name = errno.errorcode.get(exc.errno or 0, "?")
            output = f"errno={exc.errno} ({name})"

        coverage = self._kcov.collect() if self._kcov is not None else None
        kernel_log = self._kmsg.drain()
        hit = scan_for_crash(kernel_log) if kernel_log else None
        if hit:
            return ExecResult(
                crashed=True,
                timed_out=timed_out,
                output=hit,
                coverage=coverage,
                artifacts={"kmsg": kernel_log[-2000:], "last_call": output},
            )
        return ExecResult(crashed=False, timed_out=timed_out, output=output, coverage=coverage)

    def describe(self) -> str:
        iface = getattr(self, "interface", self.config.target.linux.interface)
        dev = getattr(self, "device", self.config.target.linux.device)
        return f"Linux-Kernel (interface={iface}, device={dev})"

    def seed_inputs(self) -> list[bytes]:
        # Ein paar strukturierte Start-Eingaben fuer den Korpus.
        return [b"\x00" * 8, b"\xff" * 16, bytes(range(32)), b""]

    def dictionary_tokens(self) -> list[bytes]:
        # Konfigurierte ioctl-request-Codes als 4-Byte-LE-Tokens.
        return [c.to_bytes(4, "little") for c in self.config.target.linux.ioctl_requests]

    # -- Interface-Implementierungen --------------------------------------
    def _do_ioctl(self, payload: bytes) -> str:
        import fcntl  # Linux-only, daher lazy

        if self.ioctl_requests:
            sel = payload[0] if payload else 0
            request = self.ioctl_requests[sel % len(self.ioctl_requests)]
            arg = payload
        elif len(payload) >= 4:
            request = int.from_bytes(payload[:4], "little")
            arg = payload[4:]
        else:
            request = 0
            arg = payload

        buf = bytearray(arg) if arg else bytearray(1)
        fcntl.ioctl(self._fd, request, buf, True)
        return f"ioctl request=0x{request:x} arglen={len(arg)}"

    def _do_procfs(self, payload: bytes) -> str:
        written = os.write(self._fd, payload)
        try:
            os.lseek(self._fd, 0, os.SEEK_SET)
        except OSError:
            pass
        return f"procfs write {written}B"

    def _do_syscall(self, payload: bytes) -> str:
        assert self._libc is not None
        sel = payload[0] if payload else 0
        nr = self.allowed_syscalls[sel % len(self.allowed_syscalls)]
        args = decode_syscall_args(payload[1:])
        c_args = [ctypes.c_long(a) for a in args]
        ret = self._libc.syscall(ctypes.c_long(nr), *c_args)
        return f"syscall nr={nr} ret={ret}"
