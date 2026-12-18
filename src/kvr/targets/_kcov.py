"""KCOV-Anbindung fuer coverage-gefuehrtes Fuzzing (Linux).

KCOV (``CONFIG_KCOV``) exportiert die vom aktuellen Thread durchlaufenen
Kernel-Program-Counter ueber ``/sys/kernel/debug/kcov``:

1. ``ioctl(fd, KCOV_INIT_TRACE, n)`` – Puffer fuer n Eintraege anfordern.
2. ``mmap`` des fds als Array aus ``unsigned long``.
3. ``ioctl(fd, KCOV_ENABLE, KCOV_TRACE_PC)`` – Tracing fuer DIESEN Thread an.
4. vor jedem Testfall ``buffer[0] = 0`` (Reset), danach PCs aus
   ``buffer[1 .. buffer[0]]`` lesen.
5. ``ioctl(fd, KCOV_DISABLE, 0)``.

Linux-spezifische Importe (``fcntl``, ``mmap``) sind bewusst lazy, damit das
Modul auch unter Windows importiert werden kann. Die Konstanten- und
Puffer-Logik ist als reine Funktionen testbar.
"""

from __future__ import annotations

import ctypes
import logging
import os
from collections.abc import Sequence
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    import mmap

log = logging.getLogger("kvr.kcov")

# _IOC-Richtungen (asm-generic/ioctl.h)
_IOC_NONE = 0
_IOC_READ = 2


def _ioc(direction: int, type_: int, nr: int, size: int) -> int:
    """Das ioctl-Request-Encoding des Kernels nachbilden."""
    return (direction << 30) | (size << 16) | (type_ << 8) | nr


# KCOV-Konstanten (include/uapi/linux/kcov.h), 64-bit (sizeof(unsigned long)=8)
KCOV_INIT_TRACE = _ioc(_IOC_READ, ord("c"), 1, 8)  # 0x80086301
KCOV_ENABLE = _ioc(_IOC_NONE, ord("c"), 100, 0)    # 0x6364
KCOV_DISABLE = _ioc(_IOC_NONE, ord("c"), 101, 0)   # 0x6365
KCOV_TRACE_PC = 0
KCOV_PATH = "/sys/kernel/debug/kcov"


def extract_pcs(words: Sequence[int]) -> list[int]:
    """Aus dem KCOV-Puffer die erfassten Program-Counter lesen.

    ``words[0]`` ist die Anzahl, ``words[1:1+n]`` sind die PCs. Die Anzahl wird
    defensiv auf die Pufferlaenge begrenzt.
    """
    if not words:
        return []
    count = max(0, min(int(words[0]), len(words) - 1))
    return list(words[1 : 1 + count])


class KcovTracer:
    """Thread-lokaler KCOV-Tracer. ``open()``/``enable()`` im Ausfuehr-Thread."""

    def __init__(self, cover_size: int = 64 << 10, path: str = KCOV_PATH) -> None:
        self.cover_size = cover_size
        self.path = path
        self.fd = -1
        self._mm: mmap.mmap | None = None
        self._cover: ctypes.Array | None = None
        self.enabled = False

    def open(self) -> bool:
        """KCOV oeffnen, Puffer anfordern und mappen. False bei Nichtverfuegbarkeit."""
        import fcntl
        import mmap

        try:
            self.fd = os.open(self.path, os.O_RDWR)
        except OSError as exc:
            log.warning(
                "KCOV nicht verfuegbar (%s: %s). Coverage deaktiviert – "
                "CONFIG_KCOV, gemountetes debugfs und root noetig.",
                self.path,
                exc,
            )
            return False
        try:
            fcntl.ioctl(self.fd, KCOV_INIT_TRACE, self.cover_size)
            length = self.cover_size * ctypes.sizeof(ctypes.c_ulong)
            self._mm = mmap.mmap(
                self.fd, length, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
            )
            self._cover = (ctypes.c_ulong * self.cover_size).from_buffer(self._mm)
        except OSError as exc:
            log.warning("KCOV-Initialisierung fehlgeschlagen: %s", exc)
            self.close()
            return False
        return True

    def enable(self) -> None:
        """Tracing fuer den aktuellen Thread aktivieren."""
        import fcntl

        fcntl.ioctl(self.fd, KCOV_ENABLE, KCOV_TRACE_PC)
        self.enabled = True

    def reset(self) -> None:
        if self._cover is not None:
            self._cover[0] = 0

    def collect(self) -> frozenset[int]:
        """Die seit dem letzten Reset erfassten PCs als Menge zurueckgeben."""
        if self._cover is None:
            return frozenset()
        # ctypes.Array ist zur Laufzeit index-/laengenfaehig, in den Typ-Stubs
        # aber nicht als Sequence deklariert -> fuer mypy explizit casten.
        return frozenset(extract_pcs(cast("Sequence[int]", self._cover)))

    def disable(self) -> None:
        if self.fd >= 0 and self.enabled:
            import fcntl

            try:
                fcntl.ioctl(self.fd, KCOV_DISABLE, 0)
            except OSError:
                pass
            self.enabled = False

    def close(self) -> None:
        self.disable()
        # ctypes-View loesen, bevor der mmap geschlossen wird (sonst BufferError).
        self._cover = None
        if self._mm is not None:
            try:
                self._mm.close()
            except (BufferError, OSError):
                pass
            self._mm = None
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1
