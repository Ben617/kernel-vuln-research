"""Tests fuer die Windows-Provisionierung (virtualisation/winprov.py).

Reine Textfunktionen (PowerShell-Skripte); keine echte VM noetig.
"""

from __future__ import annotations

from virtualisation import winprov
from virtualisation.base import ToolPipeline


def _win(**kw) -> ToolPipeline:
    kw.setdefault("os_name", "windows")
    kw.setdefault("remote_dir", winprov.DEFAULT_REMOTE_DIR)
    return ToolPipeline(**kw)


def test_is_windows_only_for_windows():
    assert winprov.is_windows(_win())
    assert not winprov.is_windows(ToolPipeline(os_name="linux"))
    assert not winprov.is_windows(ToolPipeline(os_name="demo"))


def test_install_script_uses_tar_venv_pip_no_sudo_no_apt():
    s = winprov.install_script(_win())
    assert "tar -xzf" in s
    assert "python -m venv .venv" in s
    assert "pip install -e ." in s
    assert "C:/Users/kvr/kvr" in s
    # Windows kennt kein sudo/apt/cloud-init.
    assert "sudo" not in s
    assert "apt-get" not in s
    assert "cloud-init" not in s


def test_fuzz_script_targets_windows_with_iterations():
    s = winprov.fuzz_script(_win(iterations=5000, coverage=True))
    assert "kvr.exe' fuzz --os windows --iterations 5000 --coverage" in s


def test_fuzz_script_without_coverage():
    s = winprov.fuzz_script(_win(coverage=False))
    assert "--coverage" not in s


def test_triage_script_runs_triage_and_report():
    s = winprov.triage_script(_win())
    assert "kvr.exe' triage" in s
    assert "report --crash" in s
    assert "Get-ChildItem crashes/*.json" in s
    # PowerShell 5.1 kennt kein '||'.
    assert "||" not in s


def test_mkdir_cmd_is_powershell_newitem():
    s = winprov.mkdir_cmd("C:/Users/kvr/kvr")
    assert "New-Item -ItemType Directory -Force -Path 'C:/Users/kvr/kvr'" in s


def test_default_remote_dir_is_windows_home():
    assert winprov.DEFAULT_REMOTE_DIR == "C:/Users/kvr/kvr"


def test_driver_remote_path_and_setup_cmd():
    p = winprov.driver_remote_path("virtualisation/scripts/setup-hevd-win.ps1")
    assert p == "C:/Users/kvr/setup-hevd-win.ps1"
    assert winprov.driver_setup_cmd(p) == (
        "$ErrorActionPreference='Stop'; "
        "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; "
        "& 'C:/Users/kvr/setup-hevd-win.ps1'"
    )


def test_driver_setup_cmd_verifier_appends_switch():
    p = "C:/Users/kvr/setup-hevd-win.ps1"
    assert winprov.driver_setup_cmd(p, verifier=False).endswith("setup-hevd-win.ps1'")
    assert winprov.driver_setup_cmd(p, verifier=True).endswith(
        "setup-hevd-win.ps1' -Verifier"
    )


def test_reboot_cmd_is_powershell_restart():
    assert winprov.reboot_cmd() == (
        "$ErrorActionPreference='Stop'; Restart-Computer -Force"
    )
