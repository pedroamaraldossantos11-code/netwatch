"""Sub-rede, parsing de rotas, classificação de interfaces e detecção (sem rede real)."""

from __future__ import annotations

from pathlib import Path

import pytest

from netwatch import network
from netwatch.network import (
    NetworkError,
    classify_by_name,
    classify_interface,
    compute_network,
    detect_network,
    has_global_ipv6,
    list_interfaces,
    parse_macos_default_route,
    parse_proc_net_route,
    parse_route_print,
    pick_default_route,
    plan_scan,
)

ROUTE_TEXT = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
    "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
    "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "tun0\t00000000\t0100000A\t0002\t0\t0\t1\t00000000\t0\t0\t0\n"
    "lixo sem campos suficientes\n"
)


class TestSubnet:
    @pytest.mark.parametrize("ip, mask, expected", [
        ("192.168.1.42", "255.255.255.0", "192.168.1.0/24"),
        ("10.0.5.130", "255.255.255.128", "10.0.5.128/25"),
        ("172.16.40.9", "255.255.0.0", "172.16.0.0/16"),
        ("192.168.0.77", "255.255.255.252", "192.168.0.76/30"),
    ])
    def test_compute_network(self, ip, mask, expected):
        assert str(compute_network(ip, mask)) == expected

    @pytest.mark.parametrize("ip, mask", [("999.1.1.1", "255.255.255.0"), ("192.168.1.1", "255.0.255.0"),
                                         ("", "255.255.255.0"), ("abc", "def")])
    def test_invalid_address_or_mask(self, ip, mask):
        with pytest.raises(NetworkError):
            compute_network(ip, mask)

    def test_plan_scan_excludes_own_ip(self):
        plan = plan_scan(compute_network("192.168.1.42", "255.255.255.0"), "192.168.1.42", 512)
        assert len(plan.targets) == 253
        assert "192.168.1.42" not in plan.targets
        assert "192.168.1.0" not in plan.targets and "192.168.1.255" not in plan.targets
        assert not plan.truncated

    def test_plan_scan_limits_large_networks(self):
        plan = plan_scan(compute_network("10.1.0.5", "255.255.0.0"), "10.1.0.5", 512)
        assert plan.truncated
        assert str(plan.network) == "10.1.0.0/23"
        assert len(plan.targets) == 509
        assert "10.1.0.5" not in plan.targets

    def test_plan_scan_follows_own_ip_when_truncating(self):
        plan = plan_scan(compute_network("10.1.200.9", "255.255.0.0"), "10.1.200.9", 254)
        assert plan.network.network_address <= __import__("ipaddress").ip_address("10.1.200.9") <= plan.network.broadcast_address


class TestRoutes:
    def test_parse_proc_net_route(self):
        entries = parse_proc_net_route(ROUTE_TEXT)
        assert len(entries) == 4  # a linha malformada é ignorada
        assert entries[0].interface == "wlan0"
        assert entries[0].gateway == "192.168.1.1"
        assert entries[1].destination == "192.168.1.0" and entries[1].mask == "255.255.255.0"

    def test_pick_default_route_prefers_lowest_metric_and_ignores_down(self):
        entries = parse_proc_net_route(ROUTE_TEXT)
        best = pick_default_route(entries)
        assert best.interface == "eth0" and best.gateway == "10.0.0.1"
        assert pick_default_route(entries, "wlan0").gateway == "192.168.1.1"
        assert pick_default_route(entries, "tun0") is None  # rota sem a flag UP
        assert pick_default_route([]) is None

    def test_parse_route_print_windows(self):
        text = "  0.0.0.0   0.0.0.0   192.168.0.1   192.168.0.20   25\n  0.0.0.0   0.0.0.0   10.0.0.1  10.0.0.8  5\n"
        assert parse_route_print(text) == [("192.168.0.1", "192.168.0.20", 25), ("10.0.0.1", "10.0.0.8", 5)]

    def test_parse_macos_default_route(self):
        text = "   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  interface: en0\n"
        assert parse_macos_default_route(text) == ("en0", "192.168.1.1")
        assert parse_macos_default_route("") == (None, None)


class TestInterfaces:
    def _sysfs(self, tmp_path: Path) -> Path:
        for name, children in {
            "wlp2s0": ["phy80211", "device"], "wlan1": ["wireless"], "docker0": ["bridge"],
            "br0": ["bridge"], "tun0": ["tun_flags"], "enp3s0": ["device"], "mystery0": [],
            "lo": [], "virbr0": ["bridge"],
        }.items():
            (tmp_path / name).mkdir()
            for child in children:
                (tmp_path / name / child).mkdir()
        (tmp_path / "wlp2s0" / "operstate").write_text("up\n")
        (tmp_path / "enp3s0" / "operstate").write_text("down\n")
        (tmp_path / "wlan1" / "operstate").write_text("unknown\n")
        return tmp_path

    @pytest.mark.parametrize("name, expected", [
        ("wlp2s0", "Wi-Fi"), ("wlan1", "Wi-Fi"), ("docker0", "Virtual"), ("virbr0", "Virtual"),
        ("br0", "Bridge"), ("tun0", "VPN/Túnel"), ("enp3s0", "Ethernet"), ("mystery0", "desconhecido"),
    ])
    def test_classify_interface(self, tmp_path, name, expected):
        assert classify_interface(name, self._sysfs(tmp_path)) == expected

    def test_list_interfaces(self, tmp_path):
        root = self._sysfs(tmp_path)
        assert "lo" not in list_interfaces(root)
        assert list_interfaces(root, only_up=True) == ["wlan1", "wlp2s0"]
        assert list_interfaces(tmp_path / "nao-existe") == []

    @pytest.mark.parametrize("name, ports, expected", [
        ("en0", {"en0": "Wi-Fi"}, "Wi-Fi"), ("en5", {"en5": "USB 10/100/1000 LAN"}, "Ethernet"),
        ("Wi-Fi", None, "Wi-Fi"), ("Ethernet 2", None, "Ethernet"), ("Conexão sem fio", None, "Wi-Fi"),
        ("outro", None, "desconhecido"),
    ])
    def test_classify_by_name(self, name, ports, expected):
        assert classify_by_name(name, ports) == expected

    def test_has_global_ipv6(self):
        text = ("fe800000000000000000000000000001 02 40 20 80 wlan0\n"
                "20010db8000000000000000000000001 02 40 00 80 eth0\n")
        assert has_global_ipv6("eth0", text)
        assert not has_global_ipv6("wlan0", text)  # só link-local
        assert not has_global_ipv6("eth1", text)


class TestDetectLinux:
    @pytest.fixture
    def fake_linux(self, tmp_path, monkeypatch):
        route = tmp_path / "route"
        route.write_text(ROUTE_TEXT)
        monkeypatch.setattr(network, "PROC_ROUTE", route)
        monkeypatch.setattr(network, "list_interfaces", lambda *a, **k: ["eth0", "wlan0"])
        monkeypatch.setattr(network, "classify_interface", lambda name, *a, **k: "Wi-Fi" if name == "wlan0" else "Ethernet")
        details = {"wlan0": ("192.168.1.42", "255.255.255.0", "AA:BB:CC:00:00:42"),
                   "eth0": ("10.0.0.8", "255.255.255.0", "AA:BB:CC:00:00:08")}
        monkeypatch.setattr(network, "linux_interface_details", lambda name, *a, **k: details.get(name))
        return route

    def test_uses_default_route_interface(self, fake_linux):
        info = detect_network(system="Linux")
        assert (info.interface, info.ip, info.gateway, info.cidr) == ("eth0", "10.0.0.8", "10.0.0.1", "10.0.0.0/24")
        assert info.connection_type == "Ethernet" and info.mac == "AA:BB:CC:00:00:08"

    def test_preferred_interface(self, fake_linux):
        info = detect_network("wlan0", system="Linux")
        assert (info.interface, info.cidr, info.gateway, info.connection_type) == (
            "wlan0", "192.168.1.0/24", "192.168.1.1", "Wi-Fi")

    def test_unknown_interface_lists_alternatives(self, fake_linux):
        with pytest.raises(NetworkError, match="eth0, wlan0"):
            detect_network("wlx999", system="Linux")

    def test_no_default_route_falls_back_to_active_interface(self, fake_linux, monkeypatch):
        fake_linux.write_text(ROUTE_TEXT.splitlines()[0] + "\n")
        monkeypatch.setattr(network, "list_interfaces", lambda *a, **k: ["wlan0"])
        info = detect_network(system="Linux")
        assert info.interface == "wlan0" and info.gateway is None

    def test_wifi_disconnected(self, fake_linux, monkeypatch):
        fake_linux.write_text("")
        monkeypatch.setattr(network, "list_interfaces", lambda *a, **k: [])
        with pytest.raises(NetworkError, match="Nenhuma interface"):
            detect_network(system="Linux")

    def test_interface_without_ipv4(self, fake_linux, monkeypatch):
        monkeypatch.setattr(network, "linux_interface_details", lambda *a, **k: None)
        with pytest.raises(NetworkError, match="IPv4"):
            detect_network("wlan0", system="Linux")

    def test_unsupported_system(self):
        with pytest.raises(NetworkError, match="não suportado"):
            detect_network(system="Plan9")
