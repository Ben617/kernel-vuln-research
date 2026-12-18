#!/usr/bin/env bash
# Treiber-Setup im Gast: HackSys Extreme Vulnerable Driver (HEVD), Linux-Port.
#
# Wird per cloud-init (write_files + runcmd) bzw. per --driver-setup in der VM
# ausgefuehrt, bevor kvr startet. Baut den absichtlich verwundbaren Uebungs-
# treiber gegen den laufenden Kernel und laedt ihn. NUR in einer isolierten VM!
#
# Der Linux-Port liegt im offiziellen Repo unter Driver/HEVD/Linux und
# registriert ein misc-Device namens "HackSysExtremeVulnerableDriver"
# -> Geraeteknoten /dev/HackSysExtremeVulnerableDriver.
#
# Das ioctl-Argument ist ein Zeiger auf struct hevd_io
#   { void *input_buffer; size_t input_buffer_length;
#     void *output_buffer; size_t output_buffer_length; }
# d.h. der Treiber dereferenziert einen User-Pointer. kvr muss daher mit
# target.linux.ioctl_arg=indirect fuzzen (siehe config.hevd-linux.example.yaml),
# sonst wird nur -EFAULT ausgeloest und kein Bug erreicht.
#
# Voraussetzungen fuer *sinnvolles* Fuzzing (nicht von diesem Skript erfuellt):
#   - Kernel mit CONFIG_KASAN=y + CONFIG_KASAN_STACK=y (erkennt auch den
#     Stack-Buffer-Overflow) und, fuer coverage-gefuehrtes Fuzzing, CONFIG_KCOV=y.
#     Ein Standard-Cloud-Kernel hat das NICHT -> dann gibt es nur Oops/Panic-
#     basierte Erkennung ueber /dev/kmsg und keine Coverage. Fuer echtes
#     KASAN/KCOV-Fuzzing einen eigens gebauten Kernel ins Gast-Image legen
#     (siehe virtualisation/scripts/build-kasan-kernel.sh).
set -eux

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y build-essential git

# Kernel-Header fuer den Modul-Build. Bei einem selbstgebauten KASAN-Kernel sind
# sie bereits per .deb installiert (/lib/modules/$(uname -r)/build existiert dann)
# und NICHT im Repo zu finden -> nur holen, wenn sie fehlen.
if [ ! -d "/lib/modules/$(uname -r)/build" ]; then
    apt-get install -y "linux-headers-$(uname -r)" || {
        echo "Keine passenden linux-headers-$(uname -r) im Repo gefunden." >&2
        echo "Bei eigenem Kernel das linux-headers-.deb mitinstallieren, z.B." >&2
        echo "  --kernel-deb <image>.deb --kernel-deb <headers>.deb" >&2
        exit 1
    }
fi

cd /opt
if [ ! -d HEVD ]; then
    git clone --depth 1 https://github.com/hacksysteam/HackSysExtremeVulnerableDriver.git HEVD
fi

# Linux-Modul bauen. Pfad im Repo: Driver/HEVD/Linux
SRC=/opt/HEVD/Driver/HEVD/Linux
if [ ! -d "$SRC" ]; then
    echo "Linux-Quellpfad $SRC nicht gefunden – Repo-Struktur geaendert?" >&2
    find /opt/HEVD/Driver -maxdepth 3 -type d >&2
    exit 1
fi
cd "$SRC"
make

# Gebautes Modul finden und laden.
KO="$(find . -maxdepth 1 -name '*.ko' | head -n1)"
if [ -z "$KO" ]; then
    echo "Kein .ko gebaut – make-Ausgabe pruefen." >&2
    exit 1
fi
insmod "$KO" || { dmesg | tail -20; exit 1; }

# Geraeteknoten pruefen (misc device, dynamischer Minor -> via devtmpfs/udev).
ls -l /dev/HackSysExtremeVulnerableDriver 2>/dev/null \
    || echo "Hinweis: Geraeteknoten pruefen (dmesg) und config target.linux.device anpassen."

# Erreichbare ioctl-Codes (die Linux-.c dispatcht nur diese vier) zur Referenz.
cat <<'IOCTLS'
HEVD-Linux erreichbare ioctl-Codes (_IOWR('h', NR, struct hevd_io), sizeof=32):
  0xC0206800  BUFFER_OVERFLOW_STACK      (NR 0)
  0xC0206802  ARBITRARY_WRITE            (NR 2)
  0xC0206809  INTEGER_OVERFLOW           (NR 9)
  0xC020680B  UNINITIALIZED_MEMORY_STACK (NR 0xB)
-> in config target.linux.ioctl_requests eintragen.
IOCTLS
