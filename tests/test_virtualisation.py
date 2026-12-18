"""Tests fuer das virtualisation-Submodul (Erkennung, Backends, Orchestrator).

Alles laeuft ohne echte VM: die Kommando-Erzeugung ist rein und wird direkt
geprueft, die Ausfuehrung ueber einen RecordingRunner abgefangen.
"""

from __future__ import annotations

from virtualisation import ssh
from virtualisation.backends import backend_names, get_backend, kvm, virtualbox, vmware, vsphere
from virtualisation.base import GuestConfig, RecordingRunner, ToolPipeline
from virtualisation.detect import detect_all, pick_backend
from virtualisation.main import main, orchestrate, remote_setup_script, tar_argv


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


# -- Remote-Skript ---------------------------------------------------------
def test_remote_setup_script_demo_with_coverage():
    s = remote_setup_script(ToolPipeline(os_name="demo", iterations=5000, coverage=True))
    assert "kvr fuzz --os demo --iterations 5000 --coverage" in s
    assert "pip install -e ." in s
    assert "kvr triage" in s


def test_remote_setup_script_without_coverage():
    s = remote_setup_script(ToolPipeline(coverage=False))
    assert "--coverage" not in s


def test_tar_argv_excludes_runtime_dirs():
    argv = tar_argv("/proj")
    assert "--exclude=.git" in argv
    assert "--exclude=crashes" in argv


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
    runner = RecordingRunner(responses={"ssh": CmdResult([], 255, "", "no route")})
    backend = get_backend("kvm", runner=runner)
    result = orchestrate(
        backend, _guest(), ToolPipeline(), runner,
        project_root=".", results_dir=str(tmp_path / "out"),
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
