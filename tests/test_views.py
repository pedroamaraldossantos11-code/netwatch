"""Renderização das telas: larguras, rolagem e segurança contra markup."""

from __future__ import annotations

import io
import time

import pytest
from rich.console import Console

from netwatch.devices import DeviceEvent, EventKind, Status
from netwatch.views import (
    ASCII_SYMBOLS,
    UNICODE_SYMBOLS,
    HeaderState,
    columns_for_width,
    details_panel,
    devices_table,
    display_name,
    display_vendor,
    event_line,
    footer_text,
    format_latency,
    header_panel,
    help_panel,
    history_devices_panel,
    messages_panel,
    settings_panel,
    visible_window,
)
from netwatch.config import Config
from tests.conftest import make_device


def render(renderable, width: int = 120) -> str:
    console = Console(file=io.StringIO(), width=width, force_terminal=False, color_system=None, highlight=False)
    console.print(renderable)
    return console.file.getvalue()


class TestHelpers:
    @pytest.mark.parametrize("width, expected, compact", [
        (80, ["sel", "status", "ip", "mac", "name", "vendor"], True),
        (100, ["sel", "status", "ip", "mac", "name", "vendor", "ping"], False),
        (120, ["sel", "status", "ip", "mac", "name", "vendor", "ping", "seen"], False),
        (160, ["sel", "status", "ip", "mac", "name", "vendor", "via", "ping", "seen"], False),
    ])
    def test_columns_for_width(self, width, expected, compact):
        assert columns_for_width(width) == (expected, compact)

    @pytest.mark.parametrize("total, selected, capacity, expected", [
        (5, 2, 10, (0, 5)), (50, 0, 10, (0, 10)), (50, 49, 10, (40, 50)), (50, 25, 10, (20, 30)), (5, 0, 0, (0, 5)),
    ])
    def test_visible_window_keeps_selection_visible(self, total, selected, capacity, expected):
        start, end = visible_window(total, selected, capacity)
        assert (start, end) == expected and (capacity <= 0 or start <= selected < end)

    def test_display_values_never_invent_data(self):
        bare = make_device(mac="00:11:22:33:44:55")
        assert display_name(bare) == "desconhecido" and display_vendor(bare) == "desconhecido"
        assert display_vendor(make_device(mac=None)) == "N/A"
        assert display_vendor(make_device(mac_randomized=True)) == "MAC privado"
        assert display_vendor(make_device(manufacturer="TP-Link")) == "TP-Link"
        assert (format_latency(None), format_latency(3.456), format_latency(12.6)) == ("N/A", "3.5 ms", "13 ms")


class TestTable:
    def test_columns_and_selection_marker(self):
        devices = [make_device("192.168.1.1", "AA:BB:CC:00:00:01", hostname="router", manufacturer="TP-Link"),
                   make_device("192.168.1.20", "AA:BB:CC:00:00:02", status=Status.UNKNOWN)]
        text = render(devices_table(devices, devices[0].key, 120, 0, UNICODE_SYMBOLS, time.time()))
        for expected in ("IP", "MAC", "NOME", "FABRICANTE", "router", "TP-Link", "desconhecido", "ONLINE",
                         "DESCONHECIDO", "▶", "Dispositivos (2)"):
            assert expected in text

    def test_untrusted_names_are_not_interpreted_as_markup(self):
        device = make_device(hostname="[bold red]pwn[/bold red]", manufacturer="[b]fab[/b]")
        text = render(devices_table([device], None, 120, 0, UNICODE_SYMBOLS, time.time()))
        assert "[bold red]pwn[/bold red]" in text and "[b]fab[/b]" in text

    def test_scrolling_window_shows_position(self):
        devices = [make_device(f"192.168.1.{i}", f"00:00:00:00:00:{i:02X}") for i in range(2, 42)]
        text = render(devices_table(devices, devices[30].key, 120, 8, UNICODE_SYMBOLS, time.time()))
        assert "192.168.1.32" in text and "192.168.1.2 " not in text and "de 40" in text

    def test_ascii_mode_has_no_unicode_box_or_dots(self):
        device = make_device(hostname="pc")
        text = render(devices_table([device], device.key, 100, 0, ASCII_SYMBOLS, time.time()))
        assert text.isascii()
        assert "ONLINE" in text and ">" in text

    def test_empty_table_message(self):
        assert "Nenhum dispositivo" in render(devices_table([], None, 100, 5, UNICODE_SYMBOLS, time.time()))


class TestPanels:
    def test_details_show_na_for_missing_data(self, info):
        device = make_device(mac=None, hostname=None, latency_ms=None, status=Status.UNKNOWN, times_seen=0)
        text = render(details_panel(device, info, UNICODE_SYMBOLS, time.time(), 100))
        for expected in ("Device Details", "IP:", "MAC:", "Hostname:", "Fabricante:", "Status:", "Latência:",
                         "Primeira vez:", "Última vez:", "N/A", "DESCONHECIDO"):
            assert expected in text

    def test_details_with_full_data(self, info):
        device = make_device("192.168.1.15", "AA:BB:CC:DD:EE:FF", hostname="Galaxy-A15",
                             manufacturer="Samsung Electronics", latency_ms=12.0, methods=("arp", "icmp"))
        text = render(details_panel(device, info, UNICODE_SYMBOLS, time.time(), 100))
        for expected in ("Galaxy-A15", "Samsung Electronics", "12 ms", "ONLINE", "ARP", "ICMP"):
            assert expected in text

    def test_header_shows_network_and_counts(self, info):
        state = HeaderState("Linux", info, {"online": 7, "unknown": 1, "offline": 2}, 1, False, 0, 3.2,
                            "ARP direto + ICMP", False)
        text = render(header_panel(state, UNICODE_SYMBOLS, 140), 140)
        for expected in ("NETWATCH PYTHON", "wlan0", "192.168.1.0/24", "192.168.1.1", "255.255.255.0",
                         "AA:BB:CC:00:00:42", "online: 7", "Novos dispositivos: 1", "ausentes: 2",
                         "Desconhecidos: 1", "Próxima varredura em 4s", "sem root"):
            assert expected in text
        state.scanning = True
        assert "Varrendo" in render(header_panel(state, ASCII_SYMBOLS, 100), 100)

    def test_header_without_gateway(self, info):
        object.__setattr__(info, "gateway", None)
        state = HeaderState("Linux", info, {}, 0, False, 0, None, "", True)
        assert "N/A" in render(header_panel(state, UNICODE_SYMBOLS, 100), 100)

    def test_event_lines_match_expected_format(self):
        new = DeviceEvent(EventKind.NEW, time.time(), "k", "192.168.1.35", "AA:BB:CC:00:00:23", "celular")
        lost = DeviceEvent(EventKind.LOST, time.time(), "k", "192.168.1.35", None, None)
        assert "[+]" in event_line(new).plain and "Novo dispositivo detectado:" in event_line(new).plain
        assert "Hostname: celular" in event_line(new).plain and "MAC: AA:BB:CC:00:00:23" in event_line(new).plain
        assert "[-]" in event_line(lost).plain and "Dispositivo não detectado: 192.168.1.35" in event_line(lost).plain

    def test_messages_panel_prioritizes_errors_and_escapes_markup(self):
        events = [DeviceEvent(EventKind.NEW, 1.0, "k", "10.0.0.2", None, "[red]x")]
        text = render(messages_panel(events, "Rede [Errno 101] indisponível", ["aviso"], UNICODE_SYMBOLS, 3), 100)
        assert "[Errno 101]" in text and "aviso" in text and "[red]x" in text
        assert "Nenhum evento" in render(messages_panel([], None, [], UNICODE_SYMBOLS, 3))

    def test_history_help_settings_and_footer(self):
        devices = [make_device(first_seen=1_700_000_000.0, last_seen=1_700_003_600.0, times_seen=27)]
        text = render(history_devices_panel(devices, None, 120, 10, UNICODE_SYMBOLS))
        assert "PRIMEIRA DETECÇÃO" in text and "27" in text
        assert "Atualizar" in render(help_panel(UNICODE_SYMBOLS)) and "AP Isolation" in render(help_panel(UNICODE_SYMBOLS), 80)
        settings = render(settings_panel(Config(), UNICODE_SYMBOLS, "Salvo."))
        assert "ligado" in settings and "Salvo." in settings
        assert "R atualizar" in footer_text("main", time.time(), None, UNICODE_SYMBOLS).plain
        assert "Atualizando" in footer_text("main", None, "Atualizando...", UNICODE_SYMBOLS).plain
