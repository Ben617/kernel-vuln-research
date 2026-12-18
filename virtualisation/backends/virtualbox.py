"""VirtualBox-Backend (``VBoxManage``).

Legt eine VM an, haengt das Basis-Image als Festplatte an, richtet NAT mit einer
SSH-Portweiterleitung (Host ``ssh_port`` -> Gast 22) ein und startet headless.
Das Image muss ein von VirtualBox lesbares Medium sein (VDI/VMDK/VHD); ein
Cloud-Image im qcow2-Format vorher z.B. mit ``qemu-img convert`` wandeln.
"""

from __future__ import annotations

from virtualisation.base import Backend, CmdResult, GuestConfig

_CTL = "SATA"
_DVD_CTL = "IDE"


def create_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "createvm", "--name", guest.name, "--ostype", "Linux_64",
            "--register"]


def modify_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "modifyvm", guest.name,
            "--memory", str(guest.memory_mb), "--cpus", str(guest.cpus),
            "--nic1", "nat"]


def portforward_argv(guest: GuestConfig) -> list[str]:
    # Regelname,Protokoll,Host-IP,Host-Port,Gast-IP,Gast-Port
    rule = f"ssh,tcp,,{guest.ssh_port},,22"
    return ["VBoxManage", "modifyvm", guest.name, "--natpf1", rule]


def storagectl_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "storagectl", guest.name,
            "--name", _CTL, "--add", "sata", "--controller", "IntelAhci"]


def storageattach_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "storageattach", guest.name,
            "--storagectl", _CTL, "--port", "0", "--device", "0",
            "--type", "hdd", "--medium", guest.image]


def ide_ctl_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "storagectl", guest.name, "--name", _DVD_CTL, "--add", "ide"]


def attach_seed_argv(guest: GuestConfig, seed_iso: str) -> list[str]:
    """cloud-init-Seed-ISO als DVD anhaengen (NoCloud-Datasource)."""
    return ["VBoxManage", "storageattach", guest.name,
            "--storagectl", _DVD_CTL, "--port", "1", "--device", "0",
            "--type", "dvddrive", "--medium", seed_iso]


def start_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "startvm", guest.name, "--type", "headless"]


def poweroff_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "controlvm", guest.name, "poweroff"]


def unregister_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "unregistervm", guest.name, "--delete"]


class VirtualBoxBackend(Backend):
    name = "virtualbox"

    def provision(self, guest: GuestConfig) -> list[CmdResult]:
        argvs = [
            create_argv(guest),
            modify_argv(guest),
            portforward_argv(guest),
            storagectl_argv(guest),
            storageattach_argv(guest),
        ]
        if guest.seed_iso:
            # cloud-init-Seed als DVD anhaengen.
            argvs += [ide_ctl_argv(guest), attach_seed_argv(guest, guest.seed_iso)]
        return self._run_all(argvs)

    def start(self, guest: GuestConfig) -> list[CmdResult]:
        return self._run_all([start_argv(guest)])

    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        # poweroff darf fehlschlagen (VM evtl. schon aus) -> beide ausfuehren.
        results = [self.runner(poweroff_argv(guest))]
        results.append(self.runner(unregister_argv(guest)))
        return results
