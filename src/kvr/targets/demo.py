"""Demo-Target: in-Python simulierter verwundbarer Treiber.

KEIN echter Kernel. Dieses Ziel bildet einen ioctl-Handler mit eingebauter
Schwachstelle nach, damit die GESAMTE Pipeline (Mutation -> Target ->
Crash-Erkennung -> Triage -> Report) ohne VM automatisiert verifizierbar ist –
und damit sich coverage-gefuehrtes Fuzzing + Dictionary vorfuehren lassen.

Protokoll des "Treibers" (Little-Endian):
    Byte 0..1 : Magic, muss 0xBAD0 sein
    Byte 2    : Opcode
    Byte 3    : Laengenfeld n
    ab Byte 4 : Nutzdaten

Eingebauter Bug: bei korrektem Magic, Opcode == 0x41 und n > 0x40, waehrend
weniger Nutzdaten folgen als n angibt, wird ein Heap-Overflow simuliert
(KASAN-artige Ausgabe -> Triage stuft ihn als kritisch ein).

Coverage: jeder korrekt passende Prefix-Schritt schaltet eine neue "Kante" frei.
Dadurch hat das coverage-gefuehrte Fuzzing einen Gradienten und findet den Bug
in ueberschaubarer Zeit statt rein zufaellig.
"""

from __future__ import annotations

from kvr.targets.base import ExecResult, Target

MAGIC = b"\xd0\xba"  # 0xBAD0 little-endian
VULN_OPCODE = 0x41


class DemoVulnTarget(Target):
    os_name = "demo"
    has_coverage = True

    def execute(self, payload: bytes) -> ExecResult:
        data = bytes(payload)
        pcs: set[int] = {0}  # Einstieg in den Handler

        if len(data) >= 2 and data[:2] == MAGIC:
            pcs.add(1)
            if len(data) >= 3:
                pcs.add(2)
                if data[2] == VULN_OPCODE:
                    pcs.add(3)
                    if len(data) >= 4:
                        pcs.add(4)
                        n = data[3]
                        body = data[4:]
                        if n > 0x40 and len(body) < n:
                            pcs.add(5)  # fehlerhafter Pfad
                            out = (
                                "KASAN: slab-out-of-bounds in demo_ioctl_handler / "
                                f"Write of size {n} (buffer hat nur {len(body)} Bytes)"
                            )
                            return ExecResult(
                                crashed=True,
                                output=out,
                                coverage=frozenset(pcs),
                                artifacts={"opcode": VULN_OPCODE, "declared_len": n},
                            )
        return ExecResult(crashed=False, coverage=frozenset(pcs))

    def describe(self) -> str:
        return "DemoVulnTarget (simulierter verwundbarer Treiber, kein echter Kernel)"

    def seed_inputs(self) -> list[bytes]:
        return [b"\x00\x00\x00\x00"]

    def dictionary_tokens(self) -> list[bytes]:
        # Dem Fuzzer die Magic- und Opcode-Konstanten als Tokens anbieten.
        return [MAGIC, bytes([VULN_OPCODE])]
