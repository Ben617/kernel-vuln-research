"""Tests fuer das virtualisation-Submodul (Erkennung, Backends, Orchestrator).

Alles laeuft ohne echte VM: die Kommando-Erzeugung ist rein und wird direkt
geprueft, die Ausfuehrung ueber einen RecordingRunner abgefangen.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from virtualisation import cloudinit, ssh
from virtualisation.backends import backend_names, get_backend, kvm, virtualbox, vmware, vsphere
from virtualisation.base import GuestConfig, RecordingRunner, ToolPipeline
from virtualisation.detect import detect_all, pick_backend
from virtualisation.main import (
    _harvest_minidumps,
    _harvest_serial_crashes,
    _kernel_version_from_debs,
    _merge_corpus,
    _merge_results,
    main,
    orchestrate,
    orchestrate_parallel,
    remote_fuzz_script,
    remote_install_script,
    remote_setup_script,
    remote_triage_script,
    tar_argv,
)


def _guest() -> GuestConfig:
    return GuestConfig(image="disk.vdi", name="t", ssh_port=2222)


# -- Erkennung -------------------------------------------------------------
def test_detect_kvm_accelerated_with_dev_kvm():
    caps = detect_all(
        has_cmd=lambda t: t == "qemu-system-x86_64",
        has_path=lambda p: p == "/dev/kvm",
        env={},
    )
    assert caps["kvm"].available
    assert caps["kvm"].accelerated


def test_detect_kvm_emulation_without_dev_kvm():
    caps = detect_all(
        has_cmd=lambda t: t == "qemu-system-x86_64",
        has_path=lambda p: False,
        env={},
    )
    assert caps["kvm"].available
    assert not caps["kvm"].accelerated


def test_detect_vsphere_needs_govc_and_url():
    caps = detect_all(has_cmd=lambda t: t == "govc", has_path=lambda p: False, env={})
    assert not caps["vsphere"].available  # GOVC_URL fehlt
    caps2 = detect_all(
        has_cmd=lambda t: t == "govc",
        has_path=lambda p: False,
        env={"GOVC_URL": "https://vc.example"},
    )
    assert caps2["vsphere"].available


def test_pick_prefers_accelerated_over_priority():
    # kvm verfuegbar aber nicht beschleunigt, virtualbox beschleunigt -> virtualbox.
    caps = detect_all(
        has_cmd=lambda t: t in ("qemu-system-x86_64", "VBoxManage"),
        has_path=lambda p: False,
        env={},
    )
    assert pick_backend(caps) == "virtualbox"


def test_pick_none_when_nothing_available():
    caps = detect_all(has_cmd=lambda t: False, has_path=lambda p: False, env={})
    assert pick_backend(caps) is None


# -- Backend-Kommandobauer -------------------------------------------------
def test_virtualbox_argv_builders():
    g = _guest()
    assert virtualbox.create_argv(g)[:2] == ["VBoxManage", "createvm"]
    assert "--natpf1" in virtualbox.portforward_argv(g)
    assert "ssh,tcp,,2222,,22" in virtualbox.portforward_argv(g)
    assert g.image in virtualbox.storageattach_argv(g)


def test_kvm_start_argv_toggles_acceleration():
    g = _guest()
    assert "-enable-kvm" in kvm.start_argv(g, accelerated=True)
    assert "-enable-kvm" not in kvm.start_argv(g, accelerated=False)
    assert "hostfwd=tcp::2222-:22" in " ".join(kvm.start_argv(g, accelerated=False))


def test_vmware_and_vsphere_builders():
    g = _guest()
    assert vmware.start_argv(g)[:3] == ["vmrun", "-T", "ws"]
    assert vsphere.clone_argv(g)[:2] == ["govc", "vm.clone"]


def test_registry_knows_all_backends():
    assert set(backend_names()) == {"kvm", "virtualbox", "vmware", "vsphere"}


# -- SSH-Kommandobauer -----------------------------------------------------
def test_ssh_argv_uses_port_and_key():
    g = GuestConfig(image="x", ssh_port=2200, ssh_key="/k")
    argv = ssh.ssh_argv(g, "true")
    assert "-p" in argv and "2200" in argv
    assert "-i" in argv and "/k" in argv
    assert argv[-1] == "true"


def test_scp_out_is_recursive():
    assert "-r" in ssh.scp_out_argv(_guest(), "/opt/kvr/crashes", "out")


def test_wait_for_ssh_retries_with_sleep_until_reachable():
    # Erst beim 3. Versuch erreichbar; dazwischen wird gewartet (hier gezaehlt).
    from virtualisation.base import CmdResult
    calls = {"ssh": 0, "sleep": 0}

    def runner(argv):
        calls["ssh"] += 1
        ok = calls["ssh"] >= 3
        return CmdResult(argv, 0 if ok else 255, "", "")

    got = ssh.wait_for_ssh(
        _guest(), runner, attempts=5,
        sleep=lambda _: calls.__setitem__("sleep", calls["sleep"] + 1),
    )
    assert got is True
    assert calls["ssh"] == 3 and calls["sleep"] == 2  # 2x gewartet vor Erfolg


def test_wait_for_ssh_gives_up_after_attempts():
    from virtualisation.base import CmdResult
    n = {"c": 0}

    def runner(argv):
        n["c"] += 1
        return CmdResult(argv, 255, "", "")

    assert ssh.wait_for_ssh(_guest(), runner, attempts=4, sleep=lambda _: None) is False
    assert n["c"] == 4


def test_wait_for_ssh_probe_is_powershell_safe_on_windows():
    # Windows-OpenSSH-Default-Shell ist PowerShell; dort ist "true" KEIN Befehl
    # (Exit 1) -> die Probe muss "exit 0" sein, sonst gilt der Gast nie als bereit.
    from virtualisation.base import CmdResult
    seen = {}

    def runner(argv):
        seen["probe"] = argv[-1]
        return CmdResult(argv, 0, "", "")

    ssh.wait_for_ssh(GuestConfig(image="x", os_name="windows"), runner,
                     attempts=1, sleep=lambda _: None)
    assert seen["probe"] == "exit 0"
    ssh.wait_for_ssh(GuestConfig(image="x", os_name="linux"), runner,
                     attempts=1, sleep=lambda _: None)
    assert seen["probe"] == "true"


# -- Remote-Skript ---------------------------------------------------------
def test_remote_setup_script_demo_with_coverage():
    s = remote_setup_script(ToolPipeline(os_name="demo", iterations=5000, coverage=True))
    assert "kvr fuzz --os demo --iterations 5000 --coverage" in s
    assert "pip install -e ." in s
    assert "kvr triage" in s
    assert "cloud-init status --wait" in s   # wartet auf die Provisionierung


def test_remote_setup_script_without_coverage():
    s = remote_setup_script(ToolPipeline(coverage=False))
    assert "--coverage" not in s


def test_remote_setup_script_demo_no_sudo():
    s = remote_setup_script(ToolPipeline(os_name="demo"))
    assert "sudo ./.venv/bin/kvr" not in s


def test_remote_setup_script_linux_uses_sudo():
    s = remote_setup_script(ToolPipeline(os_name="linux"))
    assert "sudo ./.venv/bin/kvr fuzz --os linux" in s


def test_remote_scripts_dispatch_to_windows():
    # Unter Windows liefern die Builder PowerShell statt Bash (kein sudo/apt).
    win = ToolPipeline(os_name="windows", remote_dir="C:/Users/kvr/kvr")
    inst = remote_install_script(win)
    assert "python -m venv .venv" in inst and "sudo" not in inst
    fuzz = remote_fuzz_script(win)
    assert "kvr.exe' fuzz --os windows" in fuzz
    tri = remote_triage_script(win)
    assert "kvr.exe' triage" in tri and "report --crash" in tri


def test_tar_argv_excludes_runtime_dirs():
    argv = tar_argv("/proj")
    assert "--exclude=.git" in argv
    assert "--exclude=crashes" in argv


def test_tar_argv_excludes_images_and_results():
    # Sonst packt tar das laufende VM-Image mit ein (GB-gross, Exit 1).
    argv = tar_argv("/proj")
    assert "--exclude=iso" in argv
    assert "--exclude=vm-results" in argv
    assert "--exclude=*.vmdk" in argv


# -- Orchestrator ----------------------------------------------------------
def test_orchestrate_runs_full_sequence_with_recording_runner(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    result = orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
    )
    assert result.ok
    progs = [c[0] for c in runner.calls]
    assert "VBoxManage" in progs          # provision/start
    assert "ssh" in progs                 # wait + remote run
    assert "scp" in progs                 # copy in/out
    # destroy lief (poweroff + unregister) am Ende.
    assert any("poweroff" in c for c in runner.calls)


def test_orchestrate_windows_skips_cloudinit_and_uses_powershell(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    guest = GuestConfig(image="windows10.vmdk", name="w", ssh_port=2222)
    result = orchestrate(
        backend, guest, ToolPipeline(os_name="windows", remote_dir="C:/Users/kvr/kvr"),
        runner, project_root=".", results_dir=str(tmp_path / "out"),
    )
    assert result.ok
    flat = [" ".join(c) for c in runner.calls]
    joined = "\n".join(flat)
    # Windows: kein cloud-init-Seed, kein cloud-init-Wait.
    assert "genisoimage" not in joined and "cloud-init status --wait" not in joined
    assert guest.seed_iso is None
    # Gast-Kommandos laufen als PowerShell.
    assert "New-Item -ItemType Directory" in joined
    assert "kvr.exe' fuzz --os windows" in joined
    # Serielle Konsole fuer Bugcheck-Capture ist aktiv (kein Demo-Ziel).
    assert guest.serial_log is not None
    # Minidumps werden vor dem Entfernen der VM herausgeholt.
    assert any("C:/Windows/Minidump" in line for line in flat)


def test_orchestrate_windows_driver_verifier_reboots_and_passes_switch(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    guest = GuestConfig(image="windows10.vmdk", name="w", ssh_port=2222)
    result = orchestrate(
        backend, guest, ToolPipeline(os_name="windows", remote_dir="C:/Users/kvr/kvr"),
        runner, project_root=".", results_dir=str(tmp_path / "out"),
        driver_script="virtualisation/scripts/setup-hevd-win.ps1",
        driver_verifier=True, ssh_sleep=lambda _: None,
    )
    assert result.ok
    joined = "\n".join(" ".join(c) for c in runner.calls)
    # -Verifier wird ans Setup-Skript gereicht ...
    assert "setup-hevd-win.ps1' -Verifier" in joined
    # ... und der Gast wird neu gestartet (Verifier armt erst nach Reboot).
    assert "Restart-Computer -Force" in joined


def test_orchestrate_windows_without_verifier_does_not_reboot(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    guest = GuestConfig(image="windows10.vmdk", name="w", ssh_port=2222)
    orchestrate(
        backend, guest, ToolPipeline(os_name="windows", remote_dir="C:/Users/kvr/kvr"),
        runner, project_root=".", results_dir=str(tmp_path / "out"),
        driver_script="virtualisation/scripts/setup-hevd-win.ps1",
        ssh_sleep=lambda _: None,
    )
    joined = "\n".join(" ".join(c) for c in runner.calls)
    assert "-Verifier" not in joined
    assert "Restart-Computer" not in joined


def test_harvest_serial_crashes_windows_uses_bugcheck_parser(tmp_path):
    serial = tmp_path / "serial.log"
    serial.write_text(
        "boot ok\n*** Fatal System Error: 0x00000139\n"
        "DRIVER_OVERRAN_STACK_BUFFER\n*** STOP: 0x139 (0x3,0x0,0x0,0x0)\n",
        encoding="utf-8",
    )
    guest = GuestConfig(image="w.vmdk", name="w")
    guest.serial_log = str(serial)
    n = _harvest_serial_crashes(
        guest, ToolPipeline(os_name="windows"), str(tmp_path / "out"),
    )
    assert n == 1
    crash = next((tmp_path / "out" / "crashes").glob("*.json"))
    meta = json.loads(crash.read_text())
    assert meta["os"] == "windows"
    assert "DRIVER_OVERRAN_STACK_BUFFER" in meta["output"]


def test_harvest_minidumps_records_each_dump(tmp_path):
    dumps = tmp_path / "out" / "minidumps"
    dumps.mkdir(parents=True)
    (dumps / "010124-1234-01.dmp").write_bytes(b"MDMP")
    (dumps / "010124-5678-01.dmp").write_bytes(b"MDMP")
    n = _harvest_minidumps(ToolPipeline(os_name="windows"), str(tmp_path / "out"))
    assert n == 2
    metas = [json.loads(p.read_text()) for p in (tmp_path / "out" / "crashes").glob("*.json")]
    assert all(m["artifacts"]["source"] == "minidump" for m in metas)
    assert {Path(m["artifacts"]["minidump"]).name for m in metas} == {
        "010124-1234-01.dmp", "010124-5678-01.dmp",
    }


def test_harvest_minidumps_noop_for_linux(tmp_path):
    assert _harvest_minidumps(ToolPipeline(os_name="linux"), str(tmp_path)) == 0


def test_orchestrate_keep_skips_destroy(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"), keep=True,
    )
    assert not any("poweroff" in c for c in runner.calls)


def test_orchestrate_fails_when_ssh_unreachable(tmp_path):
    from virtualisation.base import CmdResult

    # ssh schlaegt immer fehl -> wait_for_ssh False -> Abbruch.
    # ssh_sleep als No-op, sonst wuerde der Retry echt warten.
    runner = RecordingRunner(responses={"ssh": CmdResult([], 255, "", "no route")})
    backend = get_backend("kvm", runner=runner)
    result = orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        ssh_sleep=lambda _: None,
    )
    assert not result.ok


# -- CLI -------------------------------------------------------------------
def test_main_detect_only_returns_zero(capsys):
    assert main(["--detect-only"]) == 0
    out = capsys.readouterr().out
    assert "Backends" in out


def test_main_dry_run_prints_plan(capsys):
    rc = main(["--backend", "virtualbox", "--image", "disk.vdi", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "DRY-RUN" in out
    assert "VBoxManage" in out


# -- cloud-init ------------------------------------------------------------
def test_user_data_has_cloudconfig_user_key_and_packages():
    ud = cloudinit.render_user_data("kvr", "ssh-ed25519 AAAAKEY")
    assert ud.startswith("#cloud-config")
    assert "name: kvr" in ud
    assert "ssh-ed25519 AAAAKEY" in ud
    assert "python3-venv" in ud


def test_read_pubkey_placeholder_and_file(tmp_path):
    assert cloudinit.read_pubkey(None) == cloudinit.PLACEHOLDER_PUBKEY
    p = tmp_path / "k.pub"
    p.write_text("ssh-ed25519 REAL\n", encoding="utf-8")
    assert cloudinit.read_pubkey(str(p)) == "ssh-ed25519 REAL"


def test_genisoimage_argv_uses_cidata_label():
    argv = cloudinit.genisoimage_argv("user-data", "meta-data", "seed.iso")
    assert argv[:3] == ["genisoimage", "-output", "seed.iso"]
    assert "cidata" in argv


def test_genisoimage_argv_includes_network_config():
    argv = cloudinit.genisoimage_argv("ud", "md", "seed.iso", "network-config")
    assert "network-config" in argv


def test_network_config_does_dhcp_on_ethernets():
    nc = cloudinit.render_network_config()
    assert "version: 2" in nc
    assert "dhcp4: true" in nc
    assert 'name: "en*"' in nc


def test_write_seed_files_writes_network_config(tmp_path):
    ud, md, nc = cloudinit.write_seed_files(str(tmp_path), "kvr", "ssh-ed25519 K", "kvr")
    assert (tmp_path / "network-config").is_file()
    assert nc.endswith("network-config")


def test_user_data_embeds_write_files_and_runcmd():
    ud = cloudinit.render_user_data(
        "kvr", "ssh-ed25519 K",
        write_files=[("/opt/x.sh", "echo hi")],
        runcmd=["bash /opt/x.sh"],
    )
    assert "write_files:" in ud
    assert "/opt/x.sh" in ud
    assert base64.b64encode(b"echo hi").decode() in ud   # b64-kodierter Inhalt
    assert "runcmd:" in ud and "bash /opt/x.sh" in ud


def test_virtualbox_seed_attach_builders():
    g = GuestConfig(image="disk.vdi", name="t", seed_iso="seed.iso")
    assert virtualbox.ide_ctl_argv(g)[:4] == ["VBoxManage", "storagectl", "t", "--name"]
    attach = virtualbox.attach_seed_argv(g, "seed.iso")
    assert "dvddrive" in attach and "seed.iso" in attach


def test_virtualbox_uses_virtio_scsi_controller():
    # genericcloud-Images booten in VBox nur ueber virtio, nicht SATA/AHCI.
    assert "virtio-scsi" in virtualbox.storagectl_argv(_guest())


def test_virtualbox_uses_virtio_net():
    # Der e1000-Default fehlt im genericcloud-Image -> virtio-net noetig.
    argv = virtualbox.modify_argv(_guest())
    assert "--nictype1" in argv and "virtio" in argv


def test_virtualbox_destroy_detaches_before_delete():
    runner = RecordingRunner()
    g = GuestConfig(image="disk.vmdk", name="t", seed_iso="seed.iso")
    virtualbox.VirtualBoxBackend(runner=runner).destroy(g)
    cmds = runner.calls
    # Reihenfolge: ... Platte loesen ... dann unregistervm --delete.
    detach = next(i for i, c in enumerate(cmds) if "storageattach" in c and "none" in c)
    delete = next(i for i, c in enumerate(cmds) if "unregistervm" in c)
    assert detach < delete


def test_virtualbox_clone_builders():
    assert virtualbox.clonemedium_argv("base.vmdk", "run.vmdk")[:3] == [
        "VBoxManage", "clonemedium", "disk"]
    assert "--delete" in virtualbox.closemedium_argv("run.vmdk")


def test_provision_clones_work_disk_and_attaches_it():
    runner = RecordingRunner()
    g = GuestConfig(image="base.vmdk", name="t", work_disk="run.vmdk")
    virtualbox.VirtualBoxBackend(runner=runner).provision(g)
    cmds = runner.calls
    assert any("clonemedium" in c and "base.vmdk" in c and "run.vmdk" in c for c in cmds)
    # Angehaengt wird der Klon, nicht das Basis-Image.
    attach = next(c for c in cmds if "storageattach" in c and "hdd" in c)
    assert "run.vmdk" in attach and "base.vmdk" not in attach


def test_provision_without_work_disk_attaches_base():
    runner = RecordingRunner()
    g = GuestConfig(image="base.vmdk", name="t")
    virtualbox.VirtualBoxBackend(runner=runner).provision(g)
    assert not any("clonemedium" in c for c in runner.calls)
    attach = next(c for c in runner.calls if "storageattach" in c and "hdd" in c)
    assert "base.vmdk" in attach


def test_destroy_removes_work_disk_only():
    runner = RecordingRunner()
    g = GuestConfig(image="base.vmdk", name="t", work_disk="run.vmdk")
    virtualbox.VirtualBoxBackend(runner=runner).destroy(g)
    cmds = runner.calls
    # Klon wird per closemedium --delete entfernt, Basis-Image nie geloescht.
    assert any("closemedium" in c and "run.vmdk" in c and "--delete" in c for c in cmds)
    assert not any("base.vmdk" in c and "--delete" in c for c in cmds)


def test_virtualbox_snapshot_builders():
    g = _guest()
    assert virtualbox.snapshot_take_argv(g, "pre-fuzz")[-2:] == ["take", "pre-fuzz"]
    assert virtualbox.snapshot_restore_argv(g, "pre-fuzz")[-2:] == ["restore", "pre-fuzz"]


def test_backend_snapshot_default_is_noop():
    # KVM hat keine Snapshot-Unterstuetzung -> leere Schrittliste.
    assert get_backend("kvm", runner=RecordingRunner()).snapshot(_guest(), "s") == []


def test_orchestrate_builds_seed_and_attaches_it(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    guest = _guest()
    result = orchestrate(
        backend, guest, ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
    )
    assert result.ok
    progs = [c[0] for c in runner.calls]
    assert "genisoimage" in progs                       # Seed-ISO gebaut
    assert any("dvddrive" in c for c in runner.calls)   # als DVD angehaengt
    assert guest.seed_iso and guest.seed_iso.endswith("seed.iso")


def test_orchestrate_dry_run_writes_no_files(tmp_path):
    out = tmp_path / "out"
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(out), dry_run=True,
    )
    assert not out.exists()                     # keine echten Dateien im Dry-Run
    assert any(c[0] == "genisoimage" for c in runner.calls)  # aber im Plan


def test_orchestrate_clones_per_run_by_default(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
    )
    assert any("clonemedium" in c for c in runner.calls)


def test_orchestrate_reuse_base_image_skips_clone(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"), ephemeral_disk=False,
    )
    assert not any("clonemedium" in c for c in runner.calls)


def test_orchestrate_takes_snapshot_when_enabled(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"), snapshot=True,
    )
    assert any("snapshot" in c and "pre-fuzz" in c for c in runner.calls)


def test_orchestrate_runs_driver_script_remotely(tmp_path):
    # Treiber-Setup laeuft jetzt per SSH im Gast (nach evtl. Kernel-Reboot),
    # nicht mehr per cloud-init -> baut gegen den finalen Kernel.
    script = tmp_path / "setup-vuln-mod.sh"
    script.write_text("echo build-driver\n", encoding="utf-8")
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"), driver_script=str(script),
    )
    joined = [" ".join(c) for c in runner.calls]
    assert any("scp" in s and "setup-vuln-mod.sh" in s for s in joined)   # hochgeladen
    assert any("bash" in s and "setup-vuln-mod.sh" in s for s in joined)  # ausgefuehrt


def test_orchestrate_installs_kernel_deb_and_reboots(tmp_path):
    deb = tmp_path / "linux-image-6.6-kasan.deb"
    deb.write_bytes(b"fake-deb")
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        kernel_debs=[str(deb)], ssh_sleep=lambda _: None,
    )
    joined = [" ".join(c) for c in runner.calls]
    assert any("scp" in s and "linux-image-6.6-kasan.deb" in s for s in joined)
    assert any("dpkg -i" in s for s in joined)
    assert any("reboot" in s for s in joined)


def test_orchestrate_installs_multiple_kernel_debs_in_one_dpkg(tmp_path):
    image = tmp_path / "linux-image-6.6-kasan.deb"
    headers = tmp_path / "linux-headers-6.6-kasan.deb"
    image.write_bytes(b"img")
    headers.write_bytes(b"hdr")
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        kernel_debs=[str(image), str(headers)], ssh_sleep=lambda _: None,
    )
    joined = [" ".join(c) for c in runner.calls]
    # Beide .deb werden kopiert ...
    assert any("scp" in s and "linux-image-6.6-kasan.deb" in s for s in joined)
    assert any("scp" in s and "linux-headers-6.6-kasan.deb" in s for s in joined)
    # ... und in EINEM dpkg-Aufruf installiert (Header fuer den HEVD-Build).
    dpkg = [s for s in joined if "dpkg -i" in s]
    assert len(dpkg) == 1
    assert "linux-image-6.6-kasan.deb" in dpkg[0] and "linux-headers-6.6-kasan.deb" in dpkg[0]
    assert sum(1 for s in joined if "reboot" in s) == 1


def test_kernel_version_from_debs_picks_image_skips_dbg():
    debs = [
        "/x/linux-headers-6.6.0_6.6.0-2_amd64.deb",
        "/x/linux-image-6.6.0-dbg_6.6.0-2_amd64.deb",
        "/x/linux-image-6.6.0_6.6.0-2_amd64.deb",
    ]
    assert _kernel_version_from_debs(debs) == "6.6.0"
    assert _kernel_version_from_debs(None) is None
    assert _kernel_version_from_debs(["/x/linux-headers-6.6.0_amd64.deb"]) is None


def test_orchestrate_sets_grub_default_to_own_kernel(tmp_path):
    image = tmp_path / "linux-image-6.6.0_6.6.0-2_amd64.deb"
    image.write_bytes(b"img")
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        kernel_debs=[str(image)], ssh_sleep=lambda _: None,
    )
    joined = [" ".join(c) for c in runner.calls]
    # Der dpkg-Schritt setzt GRUB auf den eigenen Kernel (Version 6.6.0),
    # sonst bootet das Image seinen hoeheren Standardkernel.
    grub = [s for s in joined if "grub-set-default" in s]
    assert len(grub) == 1
    assert "update-grub" in grub[0] and "6.6.0" in grub[0]
    # ... und zwar im selben Kommando wie die Installation, vor dem Reboot.
    assert "dpkg -i" in grub[0]


# -- Serielle Konsole / Crash-Bergung --------------------------------------
def test_serial_argv_builder():
    g = GuestConfig(image="d.vmdk", name="t", serial_log="/x/serial.log")
    argv = virtualbox.serial_argv(g)
    assert argv[:3] == ["VBoxManage", "modifyvm", "t"]
    assert "--uart1" in argv and "--uartmode1" in argv
    assert argv[-2:] == ["file", "/x/serial.log"]


def test_provision_adds_serial_only_when_configured():
    # mit serial_log -> uartmode-file-Aufruf in der Provisionierung
    runner = RecordingRunner()
    g = GuestConfig(image="base.vmdk", name="t", serial_log="/x/serial.log")
    virtualbox.VirtualBoxBackend(runner=runner).provision(g)
    assert any("--uartmode1" in c and "file" in c for c in runner.calls)
    # ohne serial_log -> kein uart-Aufruf
    runner2 = RecordingRunner()
    virtualbox.VirtualBoxBackend(runner=runner2).provision(GuestConfig(image="b", name="t"))
    assert not any("--uartmode1" in c for c in runner2.calls)


def test_harvest_serial_crash_writes_record(tmp_path):
    serial = tmp_path / "serial.log"
    serial.write_text(
        "[  1.23] booting\n"
        "[  5.00] KASAN: slab-out-of-bounds in hevd_ioctl+0x1a/0x80\n"
        "[  5.01] Write of size 512 at addr ffff888012345678\n",
        encoding="utf-8",
    )
    g = GuestConfig(image="d", name="t", serial_log=str(serial))
    n = _harvest_serial_crashes(g, ToolPipeline(os_name="linux"), str(tmp_path))
    assert n == 1
    metas = list((tmp_path / "crashes").glob("*.json"))
    assert len(metas) == 1
    data = json.loads(metas[0].read_text(encoding="utf-8"))
    assert data["os"] == "linux"
    assert "KASAN" in data["output"]
    # Report unter artifacts.kmsg -> vom triage-Classifier auswertbar.
    assert "KASAN" in data["artifacts"]["kmsg"]
    assert data["artifacts"]["source"] == "serial-console"


def test_harvest_serial_multiple_crashes(tmp_path):
    # Zwei verschiedene Bugklassen, weit genug auseinander (> Default-Fenster),
    # damit sie als getrennte Reports erfasst werden.
    filler = "".join(f"[ {i}] idle\n" for i in range(70))
    serial = tmp_path / "serial.log"
    serial.write_text(
        "[ 5.0] KASAN: stack-out-of-bounds in hevd+0x1\n"
        "[ 5.1] Call Trace: hevd_ioctl\n"
        + filler
        + "[ 99.0] general protection fault in other+0x2\n",
        encoding="utf-8",
    )
    g = GuestConfig(image="d", name="t", serial_log=str(serial))
    n = _harvest_serial_crashes(g, ToolPipeline(os_name="linux"), str(tmp_path))
    assert n == 2
    assert len(list((tmp_path / "crashes").glob("*.json"))) == 2


def test_harvest_serial_clean_log_no_crash(tmp_path):
    serial = tmp_path / "serial.log"
    serial.write_text("[ 1.0] booting\n[ 2.0] systemd started\nlogin:\n", encoding="utf-8")
    g = GuestConfig(image="d", name="t", serial_log=str(serial))
    assert _harvest_serial_crashes(g, ToolPipeline(os_name="linux"), str(tmp_path)) == 0
    assert not (tmp_path / "crashes").exists()


def test_harvest_no_serial_log_is_noop(tmp_path):
    g = GuestConfig(image="d", name="t")  # serial_log None
    assert _harvest_serial_crashes(g, ToolPipeline(os_name="linux"), str(tmp_path)) == 0


def test_orchestrate_enables_serial_for_linux(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    guest = GuestConfig(image="disk.vdi", name="t", ssh_port=2222)
    orchestrate(
        backend, guest, ToolPipeline(os_name="linux"), runner,
        project_root=".", results_dir=str(tmp_path / "out"), ssh_sleep=lambda _: None,
    )
    assert guest.serial_log == str(tmp_path / "out" / "serial.log")
    assert any("--uartmode1" in c and "file" in c for c in runner.calls)


# -- Restore-Schleife ------------------------------------------------------
def test_remote_scripts_split():
    p = ToolPipeline(os_name="linux", iterations=1234, coverage=True)
    install = remote_install_script(p)
    fuzz = remote_fuzz_script(p)
    triage = remote_triage_script(p)
    # Install: entpacken + venv + pip, aber NICHT fuzzen.
    assert "pip install" in install and "kvr fuzz" not in install
    # Fuzz: nur die Schleife, mit sudo (linux) + coverage + iterations.
    assert "kvr fuzz --os linux" in fuzz and "--coverage" in fuzz and "1234" in fuzz
    assert fuzz.count("kvr fuzz") == 1 and "sudo" in fuzz
    # Triage: triage + report.
    assert "kvr triage" in triage and "kvr report" in triage
    # Die kombinierte Variante enthaelt weiterhin alle drei Schritte.
    combined = remote_setup_script(p)
    assert "pip install" in combined and "kvr fuzz" in combined and "kvr triage" in combined


def test_scp_in_recursive_flag():
    g = _guest()
    assert "-r" in ssh.scp_in_argv(g, "corpus", "/home/kvr/kvr", recursive=True)
    assert "-r" not in ssh.scp_in_argv(g, "a.sh", "/tmp/a.sh")


def test_restore_loop_resets_and_reseeds(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    rounds = 3
    orchestrate(
        backend, _guest(), ToolPipeline(os_name="linux"), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        restore_rounds=rounds, ssh_sleep=lambda _: None,
    )
    joined = [" ".join(c) for c in runner.calls]
    takes = [s for s in joined if "snapshot t take pre-fuzz" in s]
    restores = [s for s in joined if "snapshot t restore pre-fuzz" in s]
    poweroffs = [s for s in joined if "controlvm t poweroff" in s]
    fuzzes = [s for s in joined if "kvr fuzz" in s]
    # Korpus wird jede Runde herausgeholt und zwischen den Runden zurueckgespielt.
    corpus_out = [s for s in joined
                  if s.startswith("scp") and ":/home/kvr/kvr/corpus" in s]
    corpus_in = [s for s in joined if s.startswith("scp") and "-r" in s
                 and s.rstrip().endswith(":/home/kvr/kvr")]
    assert len(takes) == 1                 # Snapshot genau einmal (nach Install)
    assert len(restores) == rounds - 1     # nach jeder Runde ausser der letzten
    # power_off vor jedem Restore (rounds-1); destroy am Ende schaltet zusaetzlich aus.
    assert len(poweroffs) >= rounds - 1
    assert len(fuzzes) == rounds
    assert len(corpus_out) == rounds
    assert len(corpus_in) == rounds - 1
    # Triage laeuft nach der Schleife.
    assert any("kvr triage" in s for s in joined)


def test_no_restore_loop_keeps_single_run(tmp_path):
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(os_name="linux"), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        snapshot=True, ssh_sleep=lambda _: None,
    )
    joined = [" ".join(c) for c in runner.calls]
    assert not any("restore pre-fuzz" in s for s in joined)
    assert not any("controlvm t poweroff" in s for s in joined if "poweroff" in s and "restore" in s)
    # Kombiniertes Skript: ein Durchlauf mit allen Schritten.
    assert sum(s.count("kvr fuzz") for s in joined) == 1


# -- Parallele VMs (Saeule 3) ----------------------------------------------
def test_orchestrate_parallel_single_has_no_subdir(tmp_path):
    out = str(tmp_path / "out")
    results = orchestrate_parallel(
        lambda r: get_backend("virtualbox", runner=r),
        RecordingRunner,
        GuestConfig(image="disk.vdi", name="t", ssh_port=2222),
        ToolPipeline(), 1,
        project_root=".", results_dir=out, ssh_sleep=lambda _: None,
    )
    assert len(results) == 1 and results[0].ok
    # parallel<=1 laeuft direkt in results_dir, ohne vm-0-Unterordner.
    assert not (tmp_path / "out" / "vm-0").exists()


def test_orchestrate_parallel_runs_distinct_guests_one_tarball(tmp_path):
    runners: list[RecordingRunner] = []

    def make_runner() -> RecordingRunner:
        r = RecordingRunner()
        runners.append(r)
        return r

    results = orchestrate_parallel(
        lambda r: get_backend("virtualbox", runner=r),
        make_runner,
        GuestConfig(image="disk.vdi", name="kvr-fuzz", ssh_port=2222),
        ToolPipeline(), 3,
        project_root=".", results_dir=str(tmp_path / "out"),
        ssh_sleep=lambda _: None,
    )
    assert len(results) == 3
    assert all(r.ok for r in results)
    allcalls = [" ".join(c) for r in runners for c in r.calls]
    joined = "\n".join(allcalls)
    # Eigene VM-Namen und SSH-Ports je Gast.
    for i in range(3):
        assert f"kvr-fuzz-{i}" in joined
    for port in ("2222", "2223", "2224"):
        assert any(port in c for c in allcalls)
    # Tarball wird GENAU EINMAL gebaut (geteilt), nicht je Gast.
    assert sum(c.count("tar czf") for c in allcalls) == 1
    # Je VM ein eigener Ergebnisordner (Seed-Dateien dort).
    for i in range(3):
        assert (tmp_path / "out" / f"vm-{i}").is_dir()


def test_orchestrate_parallel_dry_run_builds_no_tarball(tmp_path):
    results = orchestrate_parallel(
        lambda r: get_backend("virtualbox", runner=r),
        RecordingRunner,
        GuestConfig(image="disk.vdi", name="kvr-fuzz", ssh_port=2222),
        ToolPipeline(), 2,
        project_root=".", results_dir=str(tmp_path / "out"),
        dry_run=True, ssh_sleep=lambda _: None,
    )
    assert len(results) == 2
    # Dry-Run schreibt keine Dateien -> keine Zusammenfuehrung, keine Ordner.
    assert not (tmp_path / "out" / "crashes").exists()


def test_merge_results_prefixes_and_counts(tmp_path):
    out = tmp_path / "out"
    for i in (0, 1):
        cdir = out / f"vm-{i}" / "crashes"
        cdir.mkdir(parents=True)
        (cdir / "abc.json").write_text("{}", encoding="utf-8")
        (cdir / "abc.bin").write_bytes(b"x")
    (out / "vm-0" / "corpus").mkdir(parents=True)
    (out / "vm-0" / "corpus" / "0001").write_bytes(b"seed")
    merged = _merge_results(str(out), 2)
    assert merged["crashes"] == 4  # 2 VMs x (json + bin)
    assert merged["corpus"] == 1
    # Praefix haelt gleichnamige Eintraege getrennt, .json/.bin behalten Stamm.
    assert (out / "crashes" / "vm0-abc.json").exists()
    assert (out / "crashes" / "vm0-abc.bin").exists()
    assert (out / "crashes" / "vm1-abc.json").exists()
    assert (out / "corpus" / "vm0-0001").exists()


# -- Korpus-Store ueber Laeufe (Saeule 3) -----------------------------------
def test_merge_corpus_dedups_by_name(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    dst = tmp_path / "store"
    dst.mkdir()
    (src / "aa.bin").write_bytes(b"x")
    (src / "aa.cov").write_text("[1]", encoding="utf-8")
    (src / "bb.bin").write_bytes(b"y")
    (dst / "aa.bin").write_bytes(b"x")  # schon im Store -> ueberspringen
    added = _merge_corpus(str(src), str(dst))
    assert added == 1                       # nur bb ist neu
    assert (dst / "bb.bin").exists()
    assert not (dst / "aa.cov").exists()    # aa uebersprungen -> cov nicht kopiert


def test_merge_corpus_missing_src_is_noop(tmp_path):
    assert _merge_corpus(str(tmp_path / "nichts"), str(tmp_path / "store")) == 0


def test_orchestrate_corpus_store_seeds_guest(tmp_path):
    store = tmp_path / "store"
    store.mkdir()
    (store / "seed1.bin").write_bytes(b"\x00hello")
    runner = RecordingRunner()
    backend = get_backend("virtualbox", runner=runner)
    orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
        corpus_store=str(store), ssh_sleep=lambda _: None,
    )
    # Store-Seed wird in den lokalen Start-Korpus uebernommen ...
    assert (tmp_path / "out" / "corpus" / "seed1.bin").exists()
    # ... und das Korpus-Verzeichnis per scp in den Gast kopiert.
    joined = [" ".join(c) for c in runner.calls]
    assert any("scp" in s and "corpus" in s for s in joined)
