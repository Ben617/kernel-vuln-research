"""virtualisation – VM-Orchestrierung fuer kvr.

Erkennt die auf dem Host verfuegbaren Hypervisoren (KVM/QEMU, VirtualBox,
VMware, vSphere), setzt in einer isolierten VM ein Ziel auf, kopiert ``kvr``
hinein, fuehrt einen Fuzzing-Lauf aus und holt Crashes/Report zurueck.

Demo-first: der Standardlauf provisioniert ein generisches Gast-Image und fuzzt
dort das Demo-Target (``--os demo``) – ohne instrumentierten Spezialkernel.
Echtes Fuzzing (``--os linux``) nutzt dasselbe Interface mit einem vom Nutzer
bereitgestellten KASAN/KCOV-Gast-Image.

Die Kommando-Erzeugung ist in reine Funktionen gekapselt (testbar), das
tatsaechliche Ausfuehren laeuft ueber einen injizierbaren ``Runner``.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
