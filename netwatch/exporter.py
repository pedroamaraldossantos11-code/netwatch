"""Exportação da lista de dispositivos para JSON ou CSV."""

from __future__ import annotations

import csv
import json
import time
from pathlib import Path
from typing import Any, Iterable, Optional

from .devices import Device
from .utils import ensure_owner

EXPORT_FIELDS = ["ip", "mac", "hostname", "manufacturer", "status", "first_seen", "last_seen",
                 "latency_ms", "interface", "times_seen"]
_FORMULA_PREFIXES = ("=", "+", "-", "@")


class ExportError(Exception):
    """Formato não suportado ou falha ao gravar o arquivo."""


def _iso(timestamp: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(timestamp))


def device_record(device: Device) -> dict[str, Any]:
    """Converte o dispositivo em um dicionário pronto para exportar."""
    return {
        "ip": device.ip,
        "mac": device.mac,
        "hostname": device.hostname,
        "manufacturer": device.manufacturer,
        "status": device.status.value,
        "first_seen": _iso(device.first_seen),
        "last_seen": _iso(device.last_seen),
        "latency_ms": round(device.latency_ms, 1) if device.latency_ms is not None else None,
        "interface": device.interface,
        "times_seen": device.times_seen,
    }


def _csv_safe(value: Any) -> Any:
    """Evita "injeção de fórmulas" ao abrir o CSV em planilhas (nomes vêm da rede)."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return "" if value is None else value


def export_devices(devices: Iterable[Device], path: Path, network: Optional[str] = None) -> Path:
    """Grava os dispositivos em ``path``; o formato vem da extensão (.json ou .csv).

    Raises:
        ExportError: extensão desconhecida ou erro de escrita.
    """
    suffix = path.suffix.lower()
    if suffix not in (".json", ".csv"):
        raise ExportError(f"Formato '{path.suffix or path.name}' não suportado. Use um arquivo .json ou .csv.")
    records = [device_record(d) for d in devices]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if suffix == ".json":
            payload = {"generated_at": _iso(time.time()), "network": network, "devices": records}
            path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=EXPORT_FIELDS)
                writer.writeheader()
                for record in records:
                    writer.writerow({k: _csv_safe(v) for k, v in record.items()})
    except OSError as exc:
        raise ExportError(f"Não foi possível gravar {path} ({exc}).") from exc
    ensure_owner(path)
    return path
