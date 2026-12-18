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


def storageattach_argv(guest: GuestConfig, medium: str | None = None) -> list[str]:
    return ["VBoxManage", "storageattach", guest.name,
            "--storagectl", _CTL, "--port", "0", "--device", "0",
            "--type", "hdd", "--medium", medium or guest.image]


def clonemedium_argv(src: str, dst: str) -> list[str]:
    """Basis-Image in eine Pro-Lauf-Arbeitskopie klonen (frische UUID)."""
    return ["VBoxManage", "clonemedium", "disk", src, dst, "--format", "VMDK"]


def closemedium_argv(path: str) -> list[str]:
    """Ein Medium aus der VBox-Registry loesen und die Datei loeschen."""
    return ["VBoxManage", "closemedium", "disk", path, "--delete"]


def serial_argv(guest: GuestConfig) -> list[str]:
    """Serielle Konsole (COM1/ttyS0) in eine Host-Datei schreiben.

    So bleibt der KASAN-/Oops-Report erhalten, selbst wenn der Kernel-Bug die
    VM toetet, bevor der Gast etwas speichern kann (vgl. syzkaller).
    """
    return ["VBoxManage", "modifyvm", guest.name,
            "--uart1", "0x3F8", "4", "--uartmode1", "file", guest.serial_log or ""]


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
        ]
        # Serielle Konsole in eine Host-Datei, falls gewuenscht (Crash-Bergung).
        if guest.serial_log:
            argvs.append(serial_argv(guest))
        results = self._run_all(argvs)
        if results and not results[-1].ok:
            return results
        # Root-Platte: entweder eine Pro-Lauf-Arbeitskopie (Basis bleibt
        # unberuehrt) oder direkt das Basis-Image.
        disk = guest.image
        if guest.work_disk:
            # Einen evtl. stehengebliebenen Klon best-effort entfernen.
            self.runner(closemedium_argv(guest.work_disk))
            results.append(self.runner(clonemedium_argv(guest.image, guest.work_disk)))
            if not results[-1].ok:
                return results
            disk = guest.work_disk
        results.append(self.runner(storageattach_argv(guest, disk)))
        if not results[-1].ok:
            return results
        if guest.seed_iso:
            # cloud-init-Seed als DVD anhaengen.
            results += self._run_all(
                [ide_ctl_argv(guest), attach_seed_argv(guest, guest.seed_iso)]
            )
        return results

    def start(self, guest: GuestConfig) -> list[CmdResult]:
        return self._run_all([start_argv(guest)])

    def snapshot(self, guest: GuestConfig, name: str) -> list[CmdResult]:
        return [self.runner(snapshot_take_argv(guest, name))]

    def restore(self, guest: GuestConfig, name: str) -> list[CmdResult]:
        return [self.runner(snapshot_restore_argv(guest, name))]

    def power_off(self, guest: GuestConfig) -> list[CmdResult]:
        # VBoxManage setzt einen Snapshot nur bei ausgeschalteter VM zurueck.
        return [self.runner(poweroff_argv(guest))]

    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        # Jeder Schritt ist Best-Effort (VM evtl. schon aus / Medium nicht da).
        results = [self.runner(poweroff_argv(guest))]
        if guest.seed_iso:
            results.append(self.runner(detach_seed_argv(guest)))
        if guest.work_disk:
            # Angehaengt ist eine Wegwerf-Arbeitskopie (nicht das Basis-Image).
            # Die Platte NICHT vorher loesen: 'unregistervm --delete' entfernt
            # dann VM, etwaige Snapshots samt Differencing-Disks UND die
            # Arbeitskopie in einem Rutsch. (Loest man die Platte vorher,
            # verwaist das Snapshot-Kind und 'closemedium' scheitert spaeter an
            # "has child media" -> stehengebliebene Medien blockieren den
            # naechsten Lauf beim 'clonemedium'.)
            results.append(self.runner(unregister_argv(guest)))
            # Falls die Arbeitskopie doch als eigenstaendiges Basis-Medium
            # stehenbleibt: best-effort aus der Registry loesen + Datei weg.
            results.append(self.runner(closemedium_argv(guest.work_disk)))
        else:
            # Direkt das Basis-Image angehaengt -> erst loesen, sonst nimmt
            # '--delete' es mit.
            results.append(self.runner(detach_disk_argv(guest)))
            results.append(self.runner(unregister_argv(guest)))
        return results
