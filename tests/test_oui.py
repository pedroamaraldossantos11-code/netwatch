"""Identificação de fabricante pelo OUI."""

from __future__ import annotations

import pytest

from netwatch.oui import OuiDatabase

SAMPLE = (
    "# comentário\n"
    "ACDE48\tFabricante 24 bits\n"
    "70B3D5A\tFabricante 28 bits\n"
    "70B3D5\tIEEE Registration Authority\n"
    "8C1F64123\tFabricante 36 bits\n"
    "8C1F64\tOutro\n"
    "A0B1C2\tPrivate\n"
    "invalido-sem-tab\n"
    "12\tprefixo curto demais\n"
)


@pytest.fixture
def oui():
    return OuiDatabase.from_text(SAMPLE)


def test_parsing_ignores_comments_and_invalid_lines(oui):
    assert len(oui) == 6


@pytest.mark.parametrize("mac", ["AC:DE:48:11:22:33", "ac-de-48-11-22-33", "acde.4811.2233", "ACDE48112233"])
def test_accepts_mac_formats(oui, mac):
    assert oui.lookup(mac) == "Fabricante 24 bits"


def test_most_specific_prefix_wins(oui):
    assert oui.lookup("70:B3:D5:A1:00:00") == "Fabricante 28 bits"
    assert oui.lookup("70:B3:D5:B1:00:00") == "IEEE Registration Authority"
    assert oui.lookup("8C:1F:64:12:3F:FF") == "Fabricante 36 bits"
    assert oui.lookup("8C:1F:64:99:00:00") == "Outro"


@pytest.mark.parametrize("mac", [None, "", "não é mac", "AC:DE:48", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"])
def test_invalid_macs_return_none(oui, mac):
    assert oui.lookup(mac) is None


def test_unknown_prefix_returns_none(oui):
    assert oui.lookup("12:34:56:78:9A:BC") is None


def test_private_entries_return_none(oui):
    assert oui.lookup("A0:B1:C2:00:00:01") is None


def test_randomized_macs_are_never_attributed():
    # bit de administração local ligado (2º dígito 2, 6, A ou E): endereço privado de celular/PC
    database = OuiDatabase.from_text("AAAAAA\tAlguém\n")
    assert database.lookup("AA:AA:AA:00:00:01") is None


def test_missing_database_file_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        OuiDatabase.load(tmp_path / "nao-existe.tsv")


class TestBundledDatabase:
    def test_known_vendors(self):
        database = OuiDatabase.load()
        assert len(database) > 30000
        assert database.lookup("B8:27:EB:12:34:56") == "Raspberry Pi Foundation"
        assert database.lookup("DC:A6:32:00:00:01") == "Raspberry Pi Trading Ltd"
        assert "Samsung" in database.lookup("00:00:F0:00:00:01")
        assert "Apple" in database.lookup("00:03:93:00:00:01")
