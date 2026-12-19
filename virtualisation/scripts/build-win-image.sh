#!/usr/bin/env bash
# Golden-Image-Bau fuer den Windows-Teil: eine VirtualBox-VM anlegen, die die
# Win10-22H2-ISO zusammen mit der Provisionierungs-ISO (autounattend.xml +
# win-provision.ps1) bootet und unbeaufsichtigt installiert.
#
# EINMALIG auszufuehren. Danach ist die erzeugte Platte das Basis-Image fuer den
# Orchestrator: virtualisation/main.py --os windows --image <VMDK> ... Der
# Orchestrator klont das Image pro Lauf, die Build-VM bleibt also unveraendert
# liegen (nur ausgeschaltet lassen, waehrend ein Lauf klont).
#
# ⚠️ Nur im isolierten Testlabor. Die Provisionierung aktiviert Test-Signing und
#    oeffnet SSH; das installierte Image ist ein absichtlich schwaches Fuzzing-Ziel.
#
# Voraussetzungen: VBoxManage; iso/Win10_22H2_English_x64v1.iso; iso/winprov.iso
# (bauen mit: genisoimage -J -r -V KVRPROV -o iso/winprov.iso iso/winprov-media/).
set -euo pipefail

VM="${VM:-kvr-win-build}"
# Auto-ISO mit eingebetteter /Autounattend.xml (Windows Setup durchsucht die
# Installations-ISO-Wurzel zuverlaessig; Diskette/zweite DVD werden in der fruehen
# WinPE-Phase oft nicht gelesen). Bauen: siehe docs/windows-image-runbook.md.
WIN_ISO="${WIN_ISO:-iso/Win10_22H2_auto.iso}"
PROV_ISO="${PROV_ISO:-iso/winprov.iso}"
PROV_FLP="${PROV_FLP:-iso/winprov.flp}"
DISK="${DISK:-iso/windows10.vmdk}"
DISK_MB="${DISK_MB:-40960}"
MEM_MB="${MEM_MB:-4096}"
CPUS="${CPUS:-2}"
SSH_PORT="${SSH_PORT:-2222}"
# COM1 wird in eine Datei geschrieben (NICHT disconnected lassen): die
# Provisionierung setzt "bcdedit /set debug on" + seriellen Kernel-Debug-Port.
# Bootet die VM danach mit unverbundenem COM1, haengt der Boot frueh beim
# Windows-Logo (die Kernel-Debugger-Init findet keinen Gegenpart). Der
# Datei-Modus blockiert nie und faengt zugleich serielle Bugcheck-Ausgabe ab.
COM1_LOG="${COM1_LOG:-iso/kvr-win-com1.log}"
GUI="${GUI:-1}"   # 1 = sichtbar (empfohlen fuer den ersten Lauf), 0 = headless

for f in "$WIN_ISO" "$PROV_ISO" "$PROV_FLP"; do
    [ -f "$f" ] || { echo "Fehlt: $f" >&2; exit 1; }
done
if VBoxManage showvminfo "$VM" >/dev/null 2>&1; then
    echo "VM '$VM' existiert bereits. Erst entfernen:" >&2
    echo "  VBoxManage unregistervm '$VM' --delete" >&2
    exit 1
fi
[ -f "$DISK" ] && { echo "Platte $DISK existiert schon - erst loeschen." >&2; exit 1; }

echo "== VM '$VM' anlegen =="
# Boot-Reihenfolge Platte zuerst, DVD danach: die leere Platte faellt beim
# ERSTEN Start auf die DVD zurueck (Installer laeuft), nach der Installation
# bootet die nun bootfaehige Platte -> keine Endlos-Schleife (die unbeaufsichtigte
# ISO bootet ohne "Press any key" sonst bei JEDEM Neustart neu von der DVD und
# wischt per WillWipeDisk die Platte).
VBoxManage createvm --name "$VM" --ostype Windows10_64 --register
VBoxManage modifyvm "$VM" \
    --memory "$MEM_MB" --cpus "$CPUS" --vram 128 \
    --graphicscontroller vboxsvga --audio-driver none \
    --nic1 nat --natpf1 "ssh,tcp,,${SSH_PORT},,22" \
    --uart1 0x3F8 4 --uartmode1 file "$COM1_LOG" \
    --boot1 disk --boot2 dvd --boot3 none --boot4 none

echo "== Platte + Controller =="
VBoxManage createmedium disk --filename "$DISK" --size "$DISK_MB" --format VMDK
VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci --portcount 4
VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$DISK"
VBoxManage storageattach "$VM" --storagectl SATA --port 1 --device 0 --type dvddrive --medium "$WIN_ISO"
VBoxManage storageattach "$VM" --storagectl SATA --port 2 --device 0 --type dvddrive --medium "$PROV_ISO"
# Antwortdatei zusaetzlich als Diskette: Windows Setup durchsucht A:\ schon in der
# fruehen WinPE-Phase zuverlaessig nach autounattend.xml (eine zweite DVD oft
# nicht -> sonst bleibt Setup bei der Sprach-/Regionsauswahl stehen).
VBoxManage storagectl "$VM" --name Floppy --add floppy
VBoxManage storageattach "$VM" --storagectl Floppy --port 0 --device 0 --type fdd --medium "$PROV_FLP"

echo "== VM starten (GUI=$GUI) =="
if [ "$GUI" = "1" ]; then
    VBoxManage startvm "$VM" --type gui
else
    VBoxManage startvm "$VM" --type headless
fi

cat <<EOF

VM '$VM' gestartet. Die unbeaufsichtigte Installation laeuft jetzt
(~20-40 min, mehrere automatische Neustarts). Fortschritt per SSH pruefen:

  ssh -p ${SSH_PORT} -i ~/.ssh/kvr_vm -o StrictHostKeyChecking=no kvr@127.0.0.1 hostname

Sobald das klappt, ist W1 (Boot -> SSH -> Provisionierung) durch. Danach einmal
die Build-Tools (VS Build Tools + WDK) im Gast installieren (s.
docs/windows-image-runbook.md), dann VM ausschalten -> $DISK ist das Basis-Image.
EOF
