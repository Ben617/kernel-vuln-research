#!/usr/bin/env bash
# Baut einen KASAN/KCOV-instrumentierten Linux-Kernel als .deb-Paket.
#
# NUR fuers Testlabor. Das ist ein LANGLAUFENDER Build (je nach Hardware ~1-3 h)
# und sollte auf einem leistungsfaehigen Build-Host laufen, NICHT im Fuzzing-Gast.
# Das fertige .deb wird danach per `virtualisation.main --kernel-deb <deb>` in den
# Gast provisioniert.
#
# Nutzung:
#   build-kasan-kernel.sh [KERNEL_SRC_DIR] [OUT_DIR]
#   - KERNEL_SRC_DIR: entpackter Kernel-Quellbaum. Fehlt er, wird der aktuelle
#     Debian-Kernel-Source als Basis fuer die .config genutzt (nur .config-Demo).
#   - OUT_DIR: Zielverzeichnis fuer die .deb-Pakete (Default: ./kernel-out).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FRAGMENT="$HERE/kasan-kcov.config"
SRC="${1:-}"
OUT="${2:-$PWD/kernel-out}"

if [ -z "$SRC" ] || [ ! -d "$SRC" ]; then
    cat <<MSG
Kein Kernel-Quellbaum angegeben.
Beispiel:
  # Quellen holen (eine stabile Version waehlen):
  git clone --depth 1 -b v6.6 \\
    https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git linux-src
  # Build-Abhaengigkeiten (Debian/Ubuntu); debhelper+rsync sind fuer bindeb-pkg noetig:
  sudo apt-get install -y build-essential bc bison flex libelf-dev libssl-dev \\
    dwarves kmod cpio fakeroot debhelper rsync
  $0 linux-src
MSG
    exit 2
fi

echo "[*] Basis-Config erzeugen (defconfig)"
cd "$SRC"
make defconfig

echo "[*] KASAN/KCOV-Fragment mergen: $FRAGMENT"
if [ -x scripts/kconfig/merge_config.sh ]; then
    scripts/kconfig/merge_config.sh -m .config "$FRAGMENT"
else
    cat "$FRAGMENT" >> .config
fi
make olddefconfig

echo "[*] Pruefen, dass KASAN+KCOV aktiv sind"
grep -q '^CONFIG_KASAN=y' .config || { echo "KASAN nicht gesetzt!"; exit 1; }
grep -q '^CONFIG_KCOV=y'  .config || { echo "KCOV nicht gesetzt!"; exit 1; }

echo "[*] Kernel bauen (.deb) – das dauert lange ..."
make -j"$(nproc)" bindeb-pkg

mkdir -p "$OUT"
mv -v ../linux-image-*.deb "$OUT"/ 2>/dev/null || true
mv -v ../linux-headers-*.deb "$OUT"/ 2>/dev/null || true

echo "[*] Fertig. Pakete in: $OUT"
echo "    Provisionieren z.B. mit (Image UND Header installieren – Header werden"
echo "    fuer Out-of-tree-Module wie HEVD gebraucht):"
echo "    python -m virtualisation.main --backend virtualbox --image debian.vmdk \\"
echo "      --os linux \\"
echo "      --kernel-deb $OUT/linux-image-*.deb \\"
echo "      --kernel-deb $OUT/linux-headers-*.deb \\"
echo "      --driver-setup virtualisation/scripts/setup-vuln-mod.sh --snapshot"
