"""Leitura, validação e gravação do arquivo ``config.json``."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .utils import ensure_owner

_NUMERIC_LIMITS = {"scan_interval": (1.0, 3600.0), "timeout": (0.2, 10.0)}
_INTEGER_LIMITS = {"max_workers": (1, 256), "miss_tolerance": (1, 20), "max_hosts": (16, 65534)}
_BOOLEAN_KEYS = ("history_enabled", "oui_enabled", "hostname_resolution")


@dataclass
class Config:
    """Configurações do NetWatch (todas opcionais no arquivo JSON)."""

    scan_interval: float = 5.0
    timeout: float = 1.0
    history_enabled: bool = True
    oui_enabled: bool = True
    hostname_resolution: bool = True
    max_workers: int = 64
    miss_tolerance: int = 3
    max_hosts: int = 512
    unicode: Any = "auto"  # "auto", true ou false

    def to_dict(self) -> dict[str, Any]:
        """Representação serializável em JSON."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> tuple["Config", list[str]]:
        """Cria a configuração a partir de um dicionário.

        Valores inválidos ou desconhecidos geram avisos e são ignorados (o
        valor padrão é mantido), então um ``config.json`` quebrado nunca
        impede o programa de iniciar.
        """
        config = cls()
        warnings: list[str] = []
        for key, value in data.items():
            if key in _NUMERIC_LIMITS:
                low, high = _NUMERIC_LIMITS[key]
                if _is_number(value) and low <= value <= high:
                    setattr(config, key, float(value))
                else:
                    warnings.append(f"config: '{key}' deve ser um número entre {low} e {high}; usando {getattr(config, key)}.")
            elif key in _INTEGER_LIMITS:
                low_i, high_i = _INTEGER_LIMITS[key]
                if isinstance(value, int) and not isinstance(value, bool) and low_i <= value <= high_i:
                    setattr(config, key, value)
                else:
                    warnings.append(f"config: '{key}' deve ser um inteiro entre {low_i} e {high_i}; usando {getattr(config, key)}.")
            elif key in _BOOLEAN_KEYS:
                if isinstance(value, bool):
                    setattr(config, key, value)
                else:
                    warnings.append(f"config: '{key}' deve ser true ou false; usando {getattr(config, key)}.")
            elif key == "unicode":
                if value == "auto" or isinstance(value, bool):
                    config.unicode = value
                else:
                    warnings.append("config: 'unicode' deve ser \"auto\", true ou false; usando \"auto\".")
            else:
                warnings.append(f"config: chave desconhecida '{key}' ignorada.")
        return config, warnings


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def save_config(config: Config, path: Path) -> None:
    """Grava a configuração de forma atômica (arquivo temporário + rename)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(config.to_dict(), indent=4, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temp, path)
    ensure_owner(path)


def load_config(path: Path) -> tuple[Config, list[str]]:
    """Carrega ``config.json``; cria um arquivo padrão se ele não existir.

    Retorna a configuração e uma lista de avisos legíveis para o usuário.
    """
    if not path.exists():
        config = Config()
        try:
            save_config(config, path)
        except OSError as exc:
            return config, [f"Não foi possível criar {path.name} ({exc}); usando configuração padrão."]
        return config, []

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return Config(), [f"Não foi possível ler {path.name} ({exc}); usando configuração padrão."]
    if not isinstance(data, dict):
        return Config(), [f"{path.name} deve conter um objeto JSON; usando configuração padrão."]
    return Config.from_dict(data)
