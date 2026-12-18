"""cloud-init-Provisionierung (NoCloud-Datasource).

Erzeugt ``user-data`` + ``meta-data`` und baut daraus eine Seed-ISO (Label
``cidata``), die neben dem Gast-Image eingehaengt wird. Ein **Cloud-Image**
(z.B. Debian ``genericcloud``) mit vorinstalliertem cloud-init legt daraufhin
automatisch den Nutzer an, hinterlegt den SSH-Public-Key und installiert die
Pakete fuer ``kvr`` – ohne manuelle Installation.

Wichtig: Das funktioniert mit einem **Cloud-Image**, nicht mit einer
netinst-/Installer-ISO (die nutzt preseed/autoinstall). Die ISO-Architektur muss
zum Host passen (auf x86_64-VirtualBox ein amd64-Image).
"""

from __future__ import annotations

import base64
from pathlib import Path

# Platzhalter, falls kein echter Public-Key vorliegt (z.B. im --dry-run).
PLACEHOLDER_PUBKEY = "ssh-ed25519 AAAA...<dein-public-key>"

# Pakete, die der Gast fuer `pip install -e .` und den kvr-Lauf braucht.
DEFAULT_PACKAGES = ("python3", "python3-venv", "python3-pip", "git")


def read_pubkey(path: str | None) -> str:
    """Public-Key aus einer Datei lesen; sonst Platzhalter (fuer Dry-Run/Tests)."""
    if path and Path(path).is_file():
        return Path(path).read_text(encoding="utf-8").strip()
    return PLACEHOLDER_PUBKEY


def render_user_data(
    username: str,
    ssh_pubkey: str,
    packages: tuple[str, ...] = DEFAULT_PACKAGES,
    write_files: list[tuple[str, str]] | None = None,
    runcmd: list[str] | None = None,
) -> str:
    """``#cloud-config``: Nutzer mit SSH-Key + passwortloses sudo + Pakete.

    ``write_files`` (Pfad, Inhalt) werden base64-kodiert eingebettet (robust
    gegenueber Sonderzeichen), ``runcmd`` sind Shell-Zeilen fuer den ersten Boot
    – z.B. um einen Zieltreiber zu bauen/laden.
    """
    pkg_lines = "\n".join(f"  - {p}" for p in packages)
    out = (
        "#cloud-config\n"
        f"hostname: {username}-vm\n"
        "ssh_pwauth: false\n"
        "users:\n"
        f"  - name: {username}\n"
        "    sudo: 'ALL=(ALL) NOPASSWD:ALL'\n"
        "    groups: [sudo]\n"
        "    shell: /bin/bash\n"
        "    lock_passwd: true\n"
        "    ssh_authorized_keys:\n"
        f"      - {ssh_pubkey}\n"
        "package_update: true\n"
        "packages:\n"
        f"{pkg_lines}\n"
    )
    if write_files:
        out += "write_files:\n"
        for path, content in write_files:
            b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
            out += (
                f"  - path: {path}\n"
                "    permissions: '0755'\n"
                "    encoding: b64\n"
                f"    content: {b64}\n"
            )
    if runcmd:
        out += "runcmd:\n"
        for cmd in runcmd:
            out += f"  - {cmd}\n"
    return out


def render_meta_data(instance_id: str) -> str:
    return f"instance-id: {instance_id}\nlocal-hostname: {instance_id}\n"


def render_network_config() -> str:
    """NoCloud ``network-config`` (v2): DHCP auf allen en*/eth*-Interfaces.

    Noetig, weil cloud-init die NIC sonst ``unmanaged`` laesst (kein DHCP, kein
    Netz) – der Gast ist dann nicht per SSH erreichbar. Mit VirtualBox ausserdem
    einen **virtio-net**-Adapter nutzen (der e1000-Default fehlt im schlanken
    genericcloud-Image, dann gibt es gar keine Schnittstelle).
    """
    return (
        "version: 2\n"
        "ethernets:\n"
        "  zz-all-en:\n"
        "    match: {name: \"en*\"}\n"
        "    dhcp4: true\n"
        "  zz-all-eth:\n"
        "    match: {name: \"eth*\"}\n"
        "    dhcp4: true\n"
    )


def genisoimage_argv(
    user_data: str, meta_data: str, out: str, network_config: str | None = None
) -> list[str]:
    """``genisoimage``-Kommandozeile fuer die NoCloud-Seed-ISO (Label cidata)."""
    files = [user_data, meta_data]
    if network_config:
        files.append(network_config)
    return [
        "genisoimage", "-output", out, "-volid", "cidata",
        "-joliet", "-rock", *files,
    ]


def write_seed_files(
    seed_dir: str,
    username: str,
    ssh_pubkey: str,
    instance_id: str,
    packages: tuple[str, ...] = DEFAULT_PACKAGES,
    write_files: list[tuple[str, str]] | None = None,
    runcmd: list[str] | None = None,
) -> tuple[str, str, str]:
    """user-data/meta-data/network-config in ``seed_dir`` schreiben.

    Liefert deren Pfade (user-data, meta-data, network-config).
    """
    d = Path(seed_dir)
    d.mkdir(parents=True, exist_ok=True)
    ud = d / "user-data"
    md = d / "meta-data"
    nc = d / "network-config"
    ud.write_text(
        render_user_data(username, ssh_pubkey, packages, write_files, runcmd),
        encoding="utf-8",
    )
    md.write_text(render_meta_data(instance_id), encoding="utf-8")
    nc.write_text(render_network_config(), encoding="utf-8")
    return str(ud), str(md), str(nc)
