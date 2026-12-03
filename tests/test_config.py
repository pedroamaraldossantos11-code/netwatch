"""Leitura, validação e criação do config.json."""

from __future__ import annotations

import json

from netwatch.config import Config, load_config, save_config


def test_missing_file_creates_default_config(tmp_path):
    path = tmp_path / "config.json"
    config, warnings = load_config(path)
    assert warnings == [] and config == Config()
    saved = json.loads(path.read_text())
    assert saved["scan_interval"] == 5.0 and saved["history_enabled"] is True
    assert {"timeout", "oui_enabled", "hostname_resolution"} <= set(saved)


def test_reads_valid_values(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"scan_interval": 10, "timeout": 2.5, "history_enabled": False,
                                "oui_enabled": False, "hostname_resolution": False, "max_workers": 8}))
    config, warnings = load_config(path)
    assert warnings == []
    assert (config.scan_interval, config.timeout, config.max_workers) == (10.0, 2.5, 8)
    assert not config.history_enabled and not config.oui_enabled and not config.hostname_resolution


def test_partial_file_keeps_defaults(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"scan_interval": 7}')
    config, warnings = load_config(path)
    assert warnings == [] and config.scan_interval == 7.0 and config.timeout == 1.0


def test_invalid_values_warn_and_fall_back(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"scan_interval": -3, "timeout": "rápido", "history_enabled": "sim",
                                "max_workers": 0, "miss_tolerance": True, "unicode": "talvez", "foo": 1}))
    config, warnings = load_config(path)
    assert config == Config()
    joined = " ".join(warnings)
    for key in ("scan_interval", "timeout", "history_enabled", "max_workers", "miss_tolerance", "unicode", "foo"):
        assert key in joined
    assert len(warnings) == 7


def test_bool_is_not_accepted_as_number(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"scan_interval": true}')
    config, warnings = load_config(path)
    assert config.scan_interval == 5.0 and warnings


def test_broken_json_uses_defaults_with_warning(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{isto não é json")
    config, warnings = load_config(path)
    assert config == Config() and "config.json" in warnings[0]
    assert path.read_text() == "{isto não é json"  # não sobrescreve o arquivo do usuário


def test_non_object_json_uses_defaults(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("[1, 2, 3]")
    config, warnings = load_config(path)
    assert config == Config() and "objeto JSON" in warnings[0]


def test_unwritable_location_still_returns_defaults(tmp_path):
    blocker = tmp_path / "arquivo"
    blocker.write_text("x")
    config, warnings = load_config(blocker / "config.json")
    assert config == Config() and "Não foi possível criar" in warnings[0]


def test_save_roundtrip(tmp_path):
    path = tmp_path / "config.json"
    original = Config(scan_interval=12.0, timeout=3.0, history_enabled=False, unicode=False)
    save_config(original, path)
    loaded, warnings = load_config(path)
    assert warnings == [] and loaded == original
    assert not (tmp_path / "config.json.tmp").exists()
