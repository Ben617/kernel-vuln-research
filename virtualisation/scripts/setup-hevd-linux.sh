#!/usr/bin/env bash
# Treiber-Setup im Gast: HackSys Extreme Vulnerable Driver (HEVD), Linux.
#
# Wird per cloud-init (write_files + runcmd) in der VM ausgefuehrt, bevor kvr
# startet. Baut den absichtlich verwundbaren Uebungstreiber gegen den laufenden
# Kernel und laedt ihn. NUR in einer isolierten VM verwenden.
#
# Voraussetzungen fuer *sinnvolles* Fuzzing (nicht von diesem Skript erfuellt):
#   - Kernel mit CONFIG_KASAN=y (zuverlaessige Bug-Erkennung) und, fuer
#     coverage-gefuehrtes Fuzzing, CONFIG_KCOV=y. Ein Standard-Cloud-Kernel hat
#     beides NICHT -> hier gibt es dann nur Oops/Panic-basierte Erkennung ueber
#     /dev/kmsg und keine Coverage. Fuer echtes KASAN/KCOV-Fuzzing einen eigens
#     gebauten Kernel ins Gast-Image legen.
set -eux

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y build-essential git "linux-headers-$(uname -r)"

cd /opt
if [ ! -d HEVD ]; then
    git clone --depth 1 https://github.com/hacksysteam/HackSysExtremeVulnerableDriver.git HEVD
fi

# Linux-Modul bauen (Pfad kann je nach Repo-Stand variieren).
cd HEVD/Driver/Linux
make
insmod ./HackSysExtremeVulnerableDriver.ko || dmesg | tail -20

# Geraeteknoten pruefen (HEVD legt i.d.R. /dev/hevd an).
ls -l /dev/hevd 2>/dev/null || echo "Hinweis: Geraeteknoten pruefen (dmesg) und config.yaml target.linux.device anpassen."
