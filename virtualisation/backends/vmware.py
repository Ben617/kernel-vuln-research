"""VMware-Backend (Workstation/Fusion via ``vmrun``).

Arbeitet mit einer bestehenden ``.vmx``-VM (``guest.image`` = Pfad zur .vmx):
startet sie headless und stoppt/entfernt sie wieder. Datei-Transfer und das
Ausfuehren von ``kvr`` laufen – wie bei den anderen Backends – ueber SSH; dafuer
muss die .vmx-VM ein erreichbares Netz mit SSH-Zugang haben (z.B. NAT mit
Portweiterleitung, die in der VM/vmnet-Konfiguration hinterlegt ist).

Ein vollautomatisches Klonen aus einer Vorlage liesse sich ueber
``vmrun clone`` ergaenzen; hier bleibt es bewusst beim Start/Stopp einer
vorbereiteten VM.
"""

from __future__ import annotations

from virtualisation.base import Backend, CmdResult, GuestConfig

_HOSTTYPE = "ws"  # Workstation; fuer Fusion "fusion"


def start_argv(guest: GuestConfig) -> list[str]:
    return ["vmrun", "-T", _HOSTTYPE, "start", guest.image, "nogui"]


def stop_argv(guest: GuestConfig) -> list[str]:
    return ["vmrun", "-T", _HOSTTYPE, "stop", guest.image, "hard"]


def delete_argv(guest: GuestConfig) -> list[str]:
    return ["vmrun", "-T", _HOSTTYPE, "deleteVM", guest.image]


class VmwareBackend(Backend):
    name = "vmware"

    def provision(self, guest: GuestConfig) -> list[CmdResult]:
        # Erwartet eine vorbereitete .vmx-VM; nichts anzulegen.
        return []

    def start(self, guest: GuestConfig) -> list[CmdResult]:
        return self._run_all([start_argv(guest)])

    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        results = [self.runner(stop_argv(guest))]
        results.append(self.runner(delete_argv(guest)))
        return results
