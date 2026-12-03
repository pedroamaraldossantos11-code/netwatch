"""Linha de comando: argumentos, modos --scan/--export e códigos de saída (rede simulada)."""

from __future__ import annotations

import json

import pytest

from netwatch import cli
from netwatch import monitor as monitor_module
from netwatch.config import Config
from netwatch.network import NetworkError
from netwatch.scanner import ScanResult
from tests.conftest import make_observation


@pytest.fixture
def fake_net(info, monkeypatch):
    state = {"error": None}

    def detect(preferred=None):
        if state["error"]:
            raise state["error"]
        return info

    def scan(self, _info):
        return ScanResult([make_observation("192.168.1.1", "AC:DE:48:00:00:01")], 0.1, "teste", None, [])

    class Resolver:
        def __init__(self, *a, **k):
            pass

        def resolve(self, ip):
            return "router"

    monkeypatch.setattr(monitor_module, "detect_network", detect)
    monkeypatch.setattr(monitor_module.Scanner, "scan", scan)
    monkeypatch.setattr(monitor_module, "HostnameResolver", Resolver)
    return state


def run(tmp_path, *args):
    return cli.main(["--data-dir", str(tmp_path / "data"), "--ascii", *args])


class TestParser:
    def test_defaults(self):
        args = cli.build_parser().parse_args([])
        assert not args.scan and args.interface is None and args.interval is None and args.export is None

    @pytest.mark.parametrize("argv", [["--interval", "0"], ["--interval", "abc"], ["--interval", "99999"],
                                      ["--timeout", "0"], ["--timeout", "-1"]])
    def test_invalid_numbers_are_rejected(self, argv, capsys):
        with pytest.raises(SystemExit) as exc:
            cli.build_parser().parse_args(argv)
        assert exc.value.code == 2
        capsys.readouterr()

    def test_overrides_apply_on_top_of_config(self):
        args = cli.build_parser().parse_args(["--interval", "10", "--timeout", "2", "--no-history",
                                              "--no-hostnames", "--no-oui", "--ascii"])
        config = Config()
        cli.apply_overrides(config, args)
        assert (config.scan_interval, config.timeout, config.unicode) == (10.0, 2.0, False)
        assert not (config.history_enabled or config.hostname_resolution or config.oui_enabled)


class TestScanMode:
    def test_scan_prints_result_and_creates_files(self, fake_net, tmp_path, capsys):
        assert run(tmp_path, "--scan") == 0
        out = capsys.readouterr().out
        for expected in ("NETWATCH", "Rede detectada: 192.168.1.0/24", "2 dispositivos encontrados.", "router",
                         "192.168.1.42", "Varredura concluída"):
            assert expected in out
        assert (tmp_path / "data" / "config.json").exists()
        assert (tmp_path / "data" / "logs" / "netwatch.log").exists()
        assert (tmp_path / "data" / "netwatch.db").exists()

    def test_export_json_and_csv_imply_single_scan(self, fake_net, tmp_path, capsys):
        out_json, out_csv = tmp_path / "d.json", tmp_path / "d.csv"
        assert run(tmp_path, "--export", str(out_json)) == 0
        assert run(tmp_path, "--export", str(out_csv)) == 0
        data = json.loads(out_json.read_text(encoding="utf-8"))
        assert {d["ip"] for d in data["devices"]} == {"192.168.1.1", "192.168.1.42"}
        assert out_csv.read_text(encoding="utf-8").splitlines()[0].startswith("ip,mac,hostname,manufacturer,status")

    def test_unsupported_export_extension_fails_with_message(self, fake_net, tmp_path, capsys):
        assert run(tmp_path, "--export", str(tmp_path / "d.txt")) == 1
        assert "não suportado" in capsys.readouterr().out

    def test_network_error_exits_with_explanation(self, fake_net, tmp_path, capsys):
        fake_net["error"] = NetworkError("Wi-Fi desconectado: sem interface ativa")
        assert run(tmp_path, "--scan") == 1
        assert "Wi-Fi desconectado" in capsys.readouterr().out

    def test_unwritable_data_dir_is_explained(self, fake_net, tmp_path, capsys):
        blocker = tmp_path / "arquivo"
        blocker.write_text("x")
        assert cli.main(["--data-dir", str(blocker / "sub"), "--scan"]) == 1
        assert "--data-dir" in capsys.readouterr().err

    def test_ctrl_c_is_handled(self, fake_net, tmp_path, capsys, monkeypatch):
        def interrupt(self):
            raise KeyboardInterrupt

        monkeypatch.setattr(monitor_module.Monitor, "scan_once", interrupt)
        assert run(tmp_path, "--scan") == 130
        assert "Ctrl+C" in capsys.readouterr().out

    def test_missing_library_message(self, tmp_path, capsys, monkeypatch):
        import builtins

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "rich" or name.startswith("rich."):
                raise ImportError("sem rich", name="rich")
            return real_import(name, *args, **kwargs)

        for module in [m for m in __import__("sys").modules if m.startswith(("rich", "netwatch.terminal", "netwatch.views"))]:
            monkeypatch.delitem(__import__("sys").modules, module)
        monkeypatch.setattr(builtins, "__import__", fake_import)
        assert cli.main(["--data-dir", str(tmp_path), "--scan"]) == 1
        assert "pip install -r requirements.txt" in capsys.readouterr().err
