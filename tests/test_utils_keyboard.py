"""Utilitários (MAC, tempo, pastas) e decodificação de teclas."""

from __future__ import annotations

import io
import time

import pytest

from netwatch import utils
from netwatch.keyboard import decode_keys


class TestMac:
    @pytest.mark.parametrize("raw", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff",
                                     " AA:BB:CC:DD:EE:FF\n"])
    def test_normalizes_formats(self, raw):
        assert utils.normalize_mac(raw) == "AA:BB:CC:DD:EE:FF"

    def test_macos_without_leading_zeros(self):
        assert utils.normalize_mac("a:b:c:0:1:ff") == "0A:0B:0C:00:01:FF"

    @pytest.mark.parametrize("raw", [None, "", "xx:yy", "AA:BB:CC:DD:EE", "AA:BB:CC:DD:EE:FF:00", "GG:HH:II:JJ:KK:LL",
                                     "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "aabb.ccdd", "1234"])
    def test_rejects_invalid_null_and_broadcast(self, raw):
        assert utils.normalize_mac(raw) is None

    def test_locally_administered(self):
        assert utils.is_locally_administered("DA:A1:19:00:00:01")      # MAC aleatório típico de celular
        assert not utils.is_locally_administered("B8:27:EB:00:00:01")  # Raspberry Pi (fabricante real)
        assert not utils.is_locally_administered("lixo")

    def test_mask_mac_hides_device_part(self):
        assert utils.mask_mac("B8:27:EB:12:34:56") == "B8:27:EB:**:**:**"
        assert utils.mask_mac(None) == "N/A"


class TestTime:
    @pytest.mark.parametrize("seconds, expected", [(0, "agora"), (4, "agora"), (30, "há 30s"), (125, "há 2min"),
                                                   (7300, "há 2h"), (200000, "há 2d"), (-5, "agora")])
    def test_format_ago(self, seconds, expected):
        assert utils.format_ago(seconds) == expected

    def test_format_clock_and_none(self):
        assert utils.format_clock(None) == "N/A" and utils.format_datetime(None) == "N/A"
        assert len(utils.format_clock(time.time())) == 8
        assert len(utils.format_datetime(time.time())) == 19


class TestEnvironment:
    def test_app_dir_override_and_env(self, tmp_path, monkeypatch):
        assert utils.resolve_app_dir(str(tmp_path / "a")) == tmp_path / "a" and (tmp_path / "a").is_dir()
        monkeypatch.setenv("NETWATCH_HOME", str(tmp_path / "b"))
        assert utils.resolve_app_dir() == tmp_path / "b"

    def test_supports_unicode(self, monkeypatch):
        monkeypatch.setenv("TERM", "xterm-256color")
        utf = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        latin = io.TextIOWrapper(io.BytesIO(), encoding="latin-1")
        assert utils.supports_unicode(utf) and not utils.supports_unicode(latin)
        monkeypatch.setenv("TERM", "linux")
        assert not utils.supports_unicode(utf)  # console de texto do kernel

    def test_run_command_missing_binary_returns_none(self):
        assert utils.run_command(["comando-que-nao-existe-xyz"]) is None
        assert utils.run_command(["true"]).returncode == 0

    def test_logging_writes_file_and_survives_failure(self, tmp_path):
        logger, warning = utils.setup_logging(tmp_path / "logs")
        logger.info("olá")
        for handler in logger.handlers:
            handler.flush()
        assert warning is None and "olá" in (tmp_path / "logs" / "netwatch.log").read_text(encoding="utf-8")
        blocker = tmp_path / "arquivo"
        blocker.write_text("x")
        _, warning = utils.setup_logging(blocker / "logs")
        assert warning and "Logs desativados" in warning
        utils.setup_logging(tmp_path / "logs")


class TestKeys:
    @pytest.mark.parametrize("data, expected", [
        (b"r", ["r"]), (b"Q", ["Q"]), (b"\x1b[A", ["up"]), (b"\x1b[B", ["down"]), (b"\x1bOA", ["up"]),
        (b"\x1b[5~", ["pgup"]), (b"\x1b[6~", ["pgdn"]), (b"\x1b[H", ["home"]), (b"\x1b[F", ["end"]),
        (b"\x1b", ["esc"]), (b"\r", ["enter"]), (b"\n", ["enter"]), (b"\x7f", ["backspace"]),
        (b"jj", ["j", "j"]), (b"\x1b[A\x1b[B", ["up", "down"]), (b"\x1b[99~", []), (b"\x01", []),
        ("ç".encode(), ["ç"]), (b"\xff", ["�"]), (b"", []),
    ])
    def test_decode_keys(self, data, expected):
        assert decode_keys(data) == expected
