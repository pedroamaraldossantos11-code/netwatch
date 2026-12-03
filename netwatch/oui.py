"""Identificação do fabricante a partir do MAC (OUI) usando base local.

A base fica em ``netwatch/data/oui.tsv`` (uma linha ``PREFIXO<TAB>Fabricante``).
O prefixo tem 6, 7 ou 9 dígitos hexadecimais, correspondendo aos blocos de
24, 28 e 36 bits do registro IEEE; vale sempre o prefixo mais específico.
Nenhuma consulta de rede é feita.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .utils import normalize_mac

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "oui.tsv"
_PREFIX_LENGTHS = (9, 7, 6)  # do mais específico ao mais genérico


class OuiDatabase:
    """Consulta de fabricantes por prefixo de MAC."""

    def __init__(self, entries: dict[str, str]) -> None:
        self._entries = entries

    def __len__(self) -> int:
        return len(self._entries)

    @classmethod
    def from_text(cls, text: str) -> "OuiDatabase":
        """Constrói a base a partir do conteúdo do arquivo ``oui.tsv``."""
        entries: dict[str, str] = {}
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            prefix, _, vendor = line.partition("\t")
            prefix, vendor = prefix.strip().upper(), vendor.strip()
            if len(prefix) in _PREFIX_LENGTHS and vendor:
                entries[prefix] = vendor
        return cls(entries)

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "OuiDatabase":
        """Carrega a base do disco.

        Raises:
            OSError: se o arquivo não existir ou não puder ser lido.
        """
        return cls.from_text((path or DEFAULT_DB_PATH).read_text(encoding="utf-8"))

    def lookup(self, mac: Optional[str]) -> Optional[str]:
        """Retorna o fabricante do MAC ou ``None`` se não for identificado.

        MACs aleatórios/privados (bit de administração local) não pertencem a
        nenhum fabricante e sempre retornam ``None``.
        """
        normalized = normalize_mac(mac)
        if normalized is None or int(normalized[:2], 16) & 0x02:
            return None
        digits = normalized.replace(":", "")
        for length in _PREFIX_LENGTHS:
            vendor = self._entries.get(digits[:length])
            if vendor:
                return None if vendor.lower() == "private" else vendor
        return None
