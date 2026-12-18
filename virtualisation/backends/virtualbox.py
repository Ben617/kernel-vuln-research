"""VirtualBox-Backend (``VBoxManage``).

Legt eine VM an, haengt das Basis-Image als Festplatte an, richtet NAT mit einer
SSH-Portweiterleitung (Host ``ssh_port`` -> Gast 22) ein und startet headless.
Das Image muss ein von VirtualBox lesbares Medium sein (VDI/VMDK/VHD); ein
Cloud-Image im qcow2-Format vorher z.B. mit ``qemu-img convert`` wandeln.

Die Root-Platte wird ueber einen **virtio-scsi**-Controller angehaengt: Debian-
``genericcloud``-Images sind auf virtio zugeschnitten, ihr schlankes initramfs
enthaelt oft keinen AHCI/SATA-Treiber (sonst findet der Gast die Root-Platte
nicht und bootet nicht).

``destroy`` loest erst alle Medien und ruft dann ``unregistervm --delete`` –
sonst wuerde VirtualBox das angehaengte **Basis-Image mitloeschen**.
"""

from __future__ import annotations

from virtualisation.base import Backend, CmdResult, GuestConfig

_CTL = "scsi0"       # virtio-scsi-Controller fuer die Root-Platte
_DVD_CTL = "IDE"     # IDE/DVD fuer die cloud-init-Seed-ISO


def create_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "createvm", "--name", guest.name, "--ostype", "Linux_64",
            "--register"]


def modify_argv(guest: GuestConfig) -> list[str]:
    # virtio-net: der e1000-Default-Adapter fehlt im schlanken genericcloud-
    # Image -> sonst gibt es im Gast gar keine Netzwerkschnittstelle.
    return ["VBoxManage", "modifyvm", guest.name,
            "--memory", str(guest.memory_mb), "--cpus", str(guest.cpus),
            "--nic1", "nat", "--nictype1", "virtio"]


def portforward_argv(guest: GuestConfig) -> list[str]:
    # Regelname,Protokoll,Host-IP,Host-Port,Gast-IP,Gast-Port
    rule = f"ssh,tcp,,{guest.ssh_port},,22"
    return ["VBoxManage", "modifyvm", guest.name, "--natpf1", rule]


def storagectl_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "storagectl", guest.name,
            "--name", _CTL, "--add", "virtio-scsi"]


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


def detach_disk_argv(guest: GuestConfig) -> list[str]:
    """Root-Platte loesen (vor dem Loeschen der VM), damit sie erhalten bleibt."""
    return ["VBoxManage", "storageattach", guest.name,
            "--storagectl", _CTL, "--port", "0", "--device", "0", "--medium", "none"]


def detach_seed_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "storageattach", guest.name,
            "--storagectl", _DVD_CTL, "--port", "1", "--device", "0", "--medium", "none"]


def unregister_argv(guest: GuestConfig) -> list[str]:
    return ["VBoxManage", "unregistervm", guest.name, "--delete"]


def snapshot_take_argv(guest: GuestConfig, name: str) -> list[str]:
    return ["VBoxManage", "snapshot", guest.name, "take", name]


def snapshot_restore_argv(guest: GuestConfig, name: str) -> list[str]:
    return ["VBoxManage", "snapshot", guest.name, "restore", name]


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

    def snapshot(self, guest: GuestConfig, name: str) -> list[CmdResult]:
        return [self.runner(snapshot_take_argv(guest, name))]

    def restore(self, guest: GuestConfig, name: str) -> list[CmdResult]:
        return [self.runner(snapshot_restore_argv(guest, name))]

    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        # Jeder Schritt ist Best-Effort (VM evtl. schon aus / Medium nicht da).
        # WICHTIG: erst die Medien loesen, dann --delete -> das Basis-Image
        # bleibt erhalten (sonst loescht VirtualBox es mit).
        results = [self.runner(poweroff_argv(guest))]
        results.append(self.runner(detach_disk_argv(guest)))
        if guest.seed_iso:
            results.append(self.runner(detach_seed_argv(guest)))
        results.append(self.runner(unregister_argv(guest)))
        return results
