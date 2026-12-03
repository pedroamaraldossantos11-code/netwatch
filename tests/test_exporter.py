"""Exportação para JSON e CSV."""

from __future__ import annotations

import csv
import json

import pytest

from netwatch.devices import Status
from netwatch.exporter import EXPORT_FIELDS, ExportError, device_record, export_devices
from tests.conftest import make_device


def devices():
    return [
        make_device("192.168.1.15", "AA:BB:CC:DD:EE:FF", hostname="Galaxy-A15", manufacturer="Samsung Electronics",
                    latency_ms=12.34, interface="wlan0", times_seen=27),
        make_device("192.168.1.20", None, status=Status.UNKNOWN, times_seen=0),
    ]


def test_required_fields_are_exported():
    assert {"ip", "mac", "hostname", "manufacturer", "status", "first_seen", "last_seen"} <= set(EXPORT_FIELDS)


def test_device_record_values():
    record = device_record(devices()[0])
    assert record["ip"] == "192.168.1.15" and record["status"] == "ONLINE"
    assert record["latency_ms"] == 12.3 and record["times_seen"] == 27
    assert record["first_seen"].count(":") >= 2  # ISO 8601 com hora


def test_json_export(tmp_path):
    path = export_devices(devices(), tmp_path / "out" / "devices.json", network="192.168.1.0/24")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["network"] == "192.168.1.0/24" and "generated_at" in data
    first, second = data["devices"]
    assert first["hostname"] == "Galaxy-A15" and first["manufacturer"] == "Samsung Electronics"
    assert second["mac"] is None and second["hostname"] is None and second["status"] == "UNKNOWN"


def test_csv_export(tmp_path):
    path = export_devices(devices(), tmp_path / "devices.CSV")
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0].keys()) == EXPORT_FIELDS
    assert rows[0]["mac"] == "AA:BB:CC:DD:EE:FF" and rows[0]["ip"] == "192.168.1.15"
    assert rows[1]["mac"] == "" and rows[1]["hostname"] == ""  # ausente vira célula vazia


@pytest.mark.parametrize("hostname", ["=HYPERLINK(\"http://x\")", "+cmd", "-1+1", "@SUM(A1)"])
def test_csv_neutralizes_spreadsheet_formulas(tmp_path, hostname):
    path = export_devices([make_device(hostname=hostname)], tmp_path / "d.csv")
    with path.open(newline="", encoding="utf-8") as handle:
        (row,) = list(csv.DictReader(handle))
    assert row["hostname"] == "'" + hostname


def test_unicode_hostnames_survive(tmp_path):
    path = export_devices([make_device(hostname="Câmera-sala")], tmp_path / "d.json")
    assert json.loads(path.read_text(encoding="utf-8"))["devices"][0]["hostname"] == "Câmera-sala"


@pytest.mark.parametrize("name", ["devices.txt", "devices", "devices.xml"])
def test_unsupported_extension(tmp_path, name):
    with pytest.raises(ExportError, match="não suportado"):
        export_devices(devices(), tmp_path / name)


def test_write_failure_is_reported(tmp_path):
    blocker = tmp_path / "arquivo"
    blocker.write_text("x")
    with pytest.raises(ExportError, match="Não foi possível gravar"):
        export_devices(devices(), blocker / "devices.json")
