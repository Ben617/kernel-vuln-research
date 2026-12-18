"""vSphere-Backend (ESXi/vCenter via ``govc``).

Klont eine VM aus einer Vorlage (``guest.image`` = Name der Vorlage), schaltet
sie ein und wieder aus/loescht sie. Setzt eine erreichbare vSphere-Umgebung
voraus: ``govc`` im PATH und die ueblichen ``GOVC_*``-Umgebungsvariablen
(``GOVC_URL``, ``GOVC_USERNAME``, ``GOVC_PASSWORD`` ...).

Datei-Transfer und ``kvr``-Aufruf laufen ueber SSH zur Gast-IP (per DHCP/feste
IP in der Vorlage). ``govc guest.run`` waere eine Alternative ueber die
VMware-Tools, braucht aber Gast-Credentials.
"""

from __future__ import annotations

from virtualisation.base import Backend, CmdResult, GuestConfig


def clone_argv(guest: GuestConfig) -> list[str]:
    # guest.image = Vorlagenname, guest.name = Zielname.
    return ["govc", "vm.clone", "-vm", guest.image, "-on=false", guest.name]


def poweron_argv(guest: GuestConfig) -> list[str]:
    return ["govc", "vm.power", "-on", guest.name]


def poweroff_argv(guest: GuestConfig) -> list[str]:
    return ["govc", "vm.power", "-off", "-force", guest.name]


def destroy_argv(guest: GuestConfig) -> list[str]:
    return ["govc", "vm.destroy", guest.name]


class VsphereBackend(Backend):
    name = "vsphere"

    def provision(self, guest: GuestConfig) -> list[CmdResult]:
        return self._run_all([clone_argv(guest)])

    def start(self, guest: GuestConfig) -> list[CmdResult]:
        return self._run_all([poweron_argv(guest)])

    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        results = [self.runner(poweroff_argv(guest))]
        results.append(self.runner(destroy_argv(guest)))
        return results
