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
from collections.abc import Callable, Iterable, Sequence
from typing import cast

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


def _mmap_cover(fd: int, length: int) -> int:
    """KCOV-Puffer via libc ``mmap(2)`` mappen und die Adresse zurueckgeben.

    Pythons ``mmap.mmap`` ``fstat``et regulaere Dateien und lehnt ab, wenn die
    gewuenschte Laenge groesser als ``st_size`` ist ("mmap length is greater
    than file size"). Die debugfs-Datei ``/sys/kernel/debug/kcov`` meldet aber
    ``st_size == 0``, obwohl der Kernel nach ``KCOV_INIT_TRACE`` sehr wohl einen
    Puffer bereitstellt (sein mmap-Handler ignoriert die Dateigroesse). Daher
    ``mmap(2)`` direkt ueber libc aufrufen und so den Python-Check umgehen.
    """
    import mmap as _mmap

    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
        ctypes.c_int, ctypes.c_int, ctypes.c_long,
    ]
    addr = libc.mmap(
        None, length, _mmap.PROT_READ | _mmap.PROT_WRITE, _mmap.MAP_SHARED, fd, 0
    )
    # MAP_FAILED == (void*)-1 -> c_void_p liefert die groesste uintptr-Zahl;
    # NULL -> None.
    map_failed = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1
    if addr is None or int(addr) == map_failed:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err) if err else "mmap MAP_FAILED")
    return int(addr)


def _munmap(addr: int, length: int) -> None:
    """Ein per :func:`_mmap_cover` erzeugtes Mapping wieder freigeben."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.munmap(ctypes.c_void_p(addr), length)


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
        self._addr = 0
        self._length = 0
        self._cover: ctypes.Array | None = None
        self.enabled = False

    def open(self) -> bool:
        """KCOV oeffnen, Puffer anfordern und mappen. False bei Nichtverfuegbarkeit."""
        import fcntl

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
            self._length = self.cover_size * ctypes.sizeof(ctypes.c_ulong)
            # Direkt via libc mmap(2) -> Pythons st_size-Pruefung umgehen
            # (debugfs-kcov meldet st_size 0), s. _mmap_cover.
            self._addr = _mmap_cover(self.fd, self._length)
            self._cover = (ctypes.c_ulong * self.cover_size).from_address(self._addr)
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
        # ctypes-View loesen, bevor das Mapping freigegeben wird.
        self._cover = None
        if self._addr:
            try:
                _munmap(self._addr, self._length)
            except OSError:
                pass
            self._addr = 0
            self._length = 0
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


# -- Subsystem-Filter (KCOV pro Modul) -------------------------------------
def filter_pcs(pcs: Iterable[int], lo: int, hi: int) -> frozenset[int]:
    """PCs auf den Bereich ``[lo, hi)`` beschraenken (Subsystem-Isolation).

    Damit verwaessert das Coverage-Feedback nicht im uebrigen Kernel, wenn nur
    ein Modul/Subsystem interessiert. Reine Funktion.
    """
    return frozenset(pc for pc in pcs if lo <= pc < hi)


def _module_core_size(proc_modules: str, name: str) -> int | None:
    """Core-Groesse eines Moduls aus dem Text von ``/proc/modules`` (Spalte 2)."""
    for line in proc_modules.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == name:
            try:
                return int(parts[1])
            except ValueError:
                return None
    return None


def module_text_range(
    name: str, *, read_text: Callable[[str], str] | None = None
) -> tuple[int, int] | None:
    """Adressbereich ``(base, base+size)`` des geladenen Moduls oder ``None``.

    ``base`` aus ``/sys/module/<name>/sections/.text``, ``size`` aus
    ``/proc/modules`` (Core-Groesse). ``read_text`` ist fuer Tests injizierbar.
    ``None`` (Modul nicht geladen/lesbar) -> der Aufrufer bleibt bei
    ungefilterter Coverage.
    """
    def _default(path: str) -> str:
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    read = read_text or _default
    try:
        base = int(read(f"/sys/module/{name}/sections/.text").strip(), 16)
        size = _module_core_size(read("/proc/modules"), name)
    except (OSError, ValueError):
        return None
    if not size or size <= 0:
        return None
    return (base, base + size)
