"""Parsing das tabelas ARP/vizinhos, ICMP, ping e quadros ARP (sem rede)."""

from __future__ import annotations

import socket
import struct
import subprocess

import pytest

from netwatch import probes
from netwatch.probes import (
    Neighbor,
    build_arp_request,
    build_echo_request,
    command_ping,
    icmp_checksum,
    is_echo_reply,
    parse_arp_command,
    parse_arp_frame,
    parse_ip_neigh,
    parse_ping_output,
    parse_proc_net_arp,
    read_neighbors,
)

IP_NEIGH = """\
192.168.1.1 dev wlan0 lladdr aa:bb:cc:00:00:01 REACHABLE
192.168.1.15 dev wlan0 lladdr aa:bb:cc:00:00:0f STALE
192.168.1.20 dev wlan0  FAILED
192.168.1.30 dev eth0 lladdr aa:bb:cc:00:00:1e DELAY
192.168.1.40 dev wlan0 lladdr aa:bb:cc:00:00:28 router REACHABLE
fe80::1 dev wlan0 lladdr aa:bb:cc:00:00:01 router STALE
"""
PROC_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:00:00:01     *        wlan0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        wlan0
"""


class TestNeighborTables:
    def test_parse_ip_neigh(self):
        neighbors = parse_ip_neigh(IP_NEIGH)
        assert [n.ip for n in neighbors] == ["192.168.1.1", "192.168.1.15", "192.168.1.20", "192.168.1.30", "192.168.1.40"]
        assert neighbors[0] == Neighbor("192.168.1.1", "AA:BB:CC:00:00:01", "REACHABLE", "wlan0")
        assert neighbors[1].state == "STALE" and neighbors[1].usable
        assert neighbors[2].mac is None and not neighbors[2].usable
        assert neighbors[4].state == "REACHABLE"  # flag "router" não atrapalha

    def test_parse_proc_net_arp(self):
        neighbors = parse_proc_net_arp(PROC_ARP)
        assert neighbors[0].mac == "AA:BB:CC:00:00:01" and neighbors[0].usable
        assert not neighbors[1].usable  # entrada incompleta

    def test_parse_arp_command_macos_and_windows(self):
        macos = "? (192.168.1.1) at a:bb:cc:0:0:1 on en0 ifscope [ethernet]\n? (192.168.1.77) at (incomplete) on en0\n"
        windows = "  192.168.1.1           aa-bb-cc-00-00-01     dinâmico\n  224.0.0.22  01-00-5e-00-00-16  estático\n"
        (mac_entry,) = parse_arp_command(macos)
        assert (mac_entry.ip, mac_entry.mac, mac_entry.interface) == ("192.168.1.1", "0A:BB:CC:00:00:01", "en0")
        assert [n.ip for n in parse_arp_command(windows)] == ["192.168.1.1", "224.0.0.22"]

    def test_read_neighbors_filters_by_interface(self, monkeypatch):
        completed = subprocess.CompletedProcess([], 0, IP_NEIGH, "")
        monkeypatch.setattr(probes, "run_command", lambda *a, **k: completed)
        assert [n.ip for n in read_neighbors("Linux", "eth0")] == ["192.168.1.30"]
        assert len(read_neighbors("Linux")) == 5

    def test_read_neighbors_falls_back_to_proc_when_ip_missing(self, monkeypatch, tmp_path):
        monkeypatch.setattr(probes, "run_command", lambda *a, **k: None)
        monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(OSError("sem /proc")))
        assert read_neighbors("Linux") == []


class TestIcmp:
    def test_checksum_validates_to_zero(self):
        packet = build_echo_request(0x1234, 7)
        assert icmp_checksum(packet) == 0  # pacote com checksum correto soma 0xFFFF

    def test_echo_request_layout(self):
        packet = build_echo_request(0x1234, 7, b"abc")
        kind, code, _, identifier, sequence = struct.unpack("!BBHHH", packet[:8])
        assert (kind, code, identifier, sequence, packet[8:]) == (8, 0, 0x1234, 7, b"abc")

    def test_is_echo_reply_with_and_without_ip_header(self):
        reply = struct.pack("!BBHHH", 0, 0, 0, 1, 1)
        ip_header = bytes([0x45]) + b"\x00" * 19
        assert is_echo_reply(reply) and is_echo_reply(ip_header + reply)
        assert not is_echo_reply(struct.pack("!BBHHH", 3, 1, 0, 0, 0)) and not is_echo_reply(b"")

    @pytest.mark.parametrize("text, code, system, alive, latency", [
        ("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=3.21 ms", 0, "Linux", True, 3.21),
        ("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time<1 ms", 0, "Linux", True, 1.0),
        ("Resposta de 192.168.1.1: bytes=32 tempo=12ms TTL=64", 0, "Windows", True, 12.0),
        ("Reply from 192.168.1.1: bytes=32 time=7ms TTL=64", 0, "Windows", True, 7.0),
        ("Reply from 192.168.1.5: Destination host unreachable.", 0, "Windows", False, None),
        ("", 1, "Linux", False, None),
        ("64 bytes from x: ttl=64 time=0,53 ms", 0, "Linux", True, 0.53),
    ])
    def test_parse_ping_output(self, text, code, system, alive, latency):
        result = parse_ping_output(text, code, system)
        assert result.alive is alive and result.latency_ms == latency

    def test_command_ping_builds_platform_commands(self, monkeypatch):
        seen = []

        def fake(cmd, timeout):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "time=1.5 ms ttl=64", "")

        monkeypatch.setattr(probes, "run_command", fake)
        assert command_ping("10.0.0.2", 1.0, "Linux").latency_ms == 1.5
        command_ping("10.0.0.2", 1.0, "Windows")
        command_ping("10.0.0.2", 1.0, "Darwin")
        assert seen[0][:4] == ["ping", "-c", "1", "-W"] and seen[1][:3] == ["ping", "-n", "1"] and seen[2][-3:-1] == ["-W", "1000"]
        monkeypatch.setattr(probes, "run_command", lambda *a, **k: None)
        assert not command_ping("10.0.0.2", 1.0, "Linux").alive


class TestArp:
    def test_request_frame_layout(self):
        mac = bytes.fromhex("aabbcc000042")
        frame = build_arp_request(mac, "192.168.1.42", "192.168.1.7")
        assert len(frame) == 60 and frame[:6] == b"\xff" * 6 and frame[6:12] == mac
        packet = parse_arp_frame(frame)
        assert (packet.op, packet.sender_mac, packet.sender_ip, packet.target_ip) == (
            1, "AA:BB:CC:00:00:42", "192.168.1.42", "192.168.1.7")

    def test_parse_reply(self):
        sender, target = bytes.fromhex("112233445566"), bytes.fromhex("aabbcc000042")
        frame = (target + sender + struct.pack("!H", 0x0806) + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
                 + sender + socket.inet_aton("192.168.1.7") + target + socket.inet_aton("192.168.1.42"))
        packet = parse_arp_frame(frame)
        assert (packet.op, packet.sender_mac, packet.sender_ip, packet.target_ip) == (
            2, "11:22:33:44:55:66", "192.168.1.7", "192.168.1.42")

    def test_ignores_non_arp_and_malformed_frames(self):
        assert parse_arp_frame(b"\x00" * 10) is None
        assert parse_arp_frame(b"\x00" * 12 + struct.pack("!H", 0x0800) + b"\x00" * 40) is None
        bad_hw = b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", 0x0806) + struct.pack("!HHBBH", 6, 0x0800, 6, 4, 2) + b"\x00" * 20
        assert parse_arp_frame(bad_hw) is None

    def test_arp_sweep_without_privileges_raises_probe_unavailable(self, monkeypatch):
        def deny(*args, **kwargs):
            raise PermissionError("sem CAP_NET_RAW")

        monkeypatch.setattr(probes.socket, "socket", deny)
        with pytest.raises(probes.ProbeUnavailable, match="permissão"):
            probes.arp_sweep("wlan0", "AA:BB:CC:00:00:42", "192.168.1.42", ["192.168.1.1"], 0.1)
