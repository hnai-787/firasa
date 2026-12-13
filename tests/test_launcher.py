"""Desktop launcher: data folder rules, command pass-through and the release self-test."""

import json
import sys
from pathlib import Path

import pytest

from firasa import launcher


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ("APPIMAGE", "FIRASA_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(k, raising=False)


def test_data_dir_defaults_to_the_user_data_folder(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
        assert launcher.data_dir() == tmp_path / "local" / "FiRasa"
    else:
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "share"))
        assert launcher.data_dir() == tmp_path / "share" / "firasa"


def test_portable_mode_keeps_data_beside_the_app(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert launcher.data_dir(portable=True) == tmp_path / "FiRasa-data"
    (tmp_path / "portable.txt").write_text("")
    assert launcher.data_dir() == tmp_path / "FiRasa-data", "a portable.txt marker switches portable mode on"
    image = tmp_path / "apps" / "FiRasa-x86_64.AppImage"
    monkeypatch.setenv("APPIMAGE", str(image))
    assert launcher.data_dir(portable=True) == image.parent / "FiRasa-data", "beside the AppImage file, not its temporary mount"


def test_explicit_folders_win(monkeypatch, tmp_path):
    monkeypatch.setenv("FIRASA_HOME", str(tmp_path / "env"))
    assert launcher.data_dir(portable=True) == tmp_path / "env"
    assert launcher.data_dir(explicit=str(tmp_path / "x")) == tmp_path / "x"


def test_commands_run_the_cli_against_the_app_database(tmp_path, capsys):
    assert launcher.main(["--data-dir", str(tmp_path), "init"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ready"
    assert (tmp_path / "firasa.sqlite3").exists()
    assert launcher.main(["--db", str(tmp_path / "other.sqlite3"), "init"]) == 0
    assert (tmp_path / "other.sqlite3").exists()


def test_self_check_serves_page_assets_and_api(tmp_path, capsys):
    assert launcher.main(["--data-dir", str(tmp_path), "--check"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["ok"] is True and "scan_backend" in out


def test_bad_port_is_refused(tmp_path):
    with pytest.raises(SystemExit):
        launcher.main(["--data-dir", str(tmp_path), "--port", "0"])


def test_app_entry_point_is_declared():
    pyproject = Path(__file__).parents[1] / "pyproject.toml"
    if not pyproject.exists():
        pytest.skip("pyproject.toml is not part of the test container image")
    assert 'firasa-app = "firasa.launcher:main"' in pyproject.read_text(encoding="utf-8")


def test_system_tools_get_the_original_library_path(monkeypatch):
    from firasa import scanner

    env = {"LD_LIBRARY_PATH": "/tmp/_MEIxyz", "LD_LIBRARY_PATH_ORIG": "/usr/local/lib", "PATH": "/usr/bin"}
    assert scanner.system_env(env) == env, "unchanged when not running from a bundle"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert scanner.system_env(env) == {"LD_LIBRARY_PATH": "/usr/local/lib", "PATH": "/usr/bin"}
    assert scanner.system_env({"LD_LIBRARY_PATH": "/tmp/_MEIxyz", "PATH": "/usr/bin"}) == {"PATH": "/usr/bin"}
