#!/usr/bin/env python3
"""Regenera ``netwatch/data/oui.tsv`` a partir do registro IEEE.

Uso (opcional, o projeto já inclui uma base pronta)::

    python tools/update_oui.py

Baixa a lista pública de OUIs (IEEE Registration Authority, republicada em
https://github.com/silverwind/oui-data) e grava somente ``prefixo<TAB>nome``.
Nenhum dado seu é enviado; é só um download.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.request
from pathlib import Path

SOURCE_URL = "https://raw.githubusercontent.com/silverwind/oui-data/master/index.json"
OUTPUT = Path(__file__).resolve().parent.parent / "netwatch" / "data" / "oui.tsv"


def build_tsv(index: dict[str, str]) -> str:
    """Converte ``{prefixo: "Fabricante\\nEndereço..."}`` no formato do NetWatch."""
    lines = []
    for prefix, raw in sorted(index.items()):
        if len(prefix) not in (6, 7, 9):
            continue
        vendor = " ".join(raw.split("\n", 1)[0].split())
        if vendor:
            lines.append(f"{prefix.upper()}\t{vendor}")
    header = (
        "# Base OUI do NetWatch: PREFIXO<TAB>Fabricante (6, 7 ou 9 dígitos hex = blocos de 24/28/36 bits)\n"
        "# Fonte: IEEE Registration Authority via github.com/silverwind/oui-data\n"
        f"# Gerado em {time.strftime('%Y-%m-%d')} por tools/update_oui.py\n"
    )
    return header + "\n".join(lines) + "\n"


def main() -> int:
    """Baixa a lista e grava o arquivo de dados."""
    print(f"Baixando {SOURCE_URL} ...")
    try:
        with urllib.request.urlopen(SOURCE_URL, timeout=60) as response:
            index = json.load(response)
    except (OSError, ValueError) as exc:
        print(f"Falha ao baixar a base OUI: {exc}", file=sys.stderr)
        return 1
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(build_tsv(index), encoding="utf-8")
    print(f"OK: {len(index)} prefixos gravados em {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
