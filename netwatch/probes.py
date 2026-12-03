"""Técnicas de sondagem da rede local: ARP, ICMP e tabela de vizinhos.

Todas são consultas legítimas de presença de hosts (ARP request, ICMP echo e
leitura da tabela de vizinhos do sistema). Nada de varredura de portas,
captura de tráfego ou envio de pacotes forjados.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import select
import socket
import struct
import time
from typing import NamedTuple, Optional

from .utils import normalize_mac, run_command

ETH_P_ARP = 0x0806
_TRIGGER_PORT = 9  # "discard": só serve para o kernel resolver o ARP do destino
_UNUSABLE_STATES = {"FAILED", "INCOMPLETE", "NOARP"}
_NEIGH_STATES = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "FAILED", "INCOMPLETE", "NOARP"}


class ProbeUnavailable(Exception):
    """A técnica não pode ser usada (sem permissão ou sem suporte no sistema)."""


class Neighbor(NamedTuple):
    """Entrada da tabela de vizinhos (ARP) do sistema."""

    ip: str
    mac: Optional[str]
    state: str
    interface: Optional[str]

    @property
    def usable(self) -> bool:
        """True quando a entrada tem MAC e não está em estado de falha."""
        return self.mac is not None and self.state not in _UNUSABLE_STATES


class PingResult(NamedTuple):
    """Resultado de um ping."""

    alive: bool
    latency_ms: Optional[float]


class ArpPacket(NamedTuple):
    """Campos principais de um pacote ARP."""

    op: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


# --------------------------------------------------------------------------
# Tabela de vizinhos
# --------------------------------------------------------------------------
def parse_proc_net_arp(text: str) -> list[Neighbor]:
    """Interpreta ``/proc/net/arp`` (não informa estado, só se está completa)."""
    neighbors = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 6:
            continue
        try:
            complete = int(fields[2], 16) & 0x2
            ipaddress.IPv4Address(fields[0])
        except ValueError:
            continue
        mac = normalize_mac(fields[3])
        state = "UNKNOWN" if complete and mac else "INCOMPLETE"
        neighbors.append(Neighbor(fields[0], mac, state, fields[5]))
    return neighbors


def parse_ip_neigh(text: str) -> list[Neighbor]:
    """Interpreta a saída de ``ip -4 neigh show`` (inclui o estado do vizinho)."""
    neighbors = []
    for line in text.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        try:
            ipaddress.IPv4Address(tokens[0])
        except ValueError:
            continue
        interface = tokens[tokens.index("dev") + 1] if "dev" in tokens[:-1] else None
        mac = normalize_mac(tokens[tokens.index("lladdr") + 1]) if "lladdr" in tokens[:-1] else None
        last = tokens[-1].upper()
        neighbors.append(Neighbor(tokens[0], mac, last if last in _NEIGH_STATES else "UNKNOWN", interface))
    return neighbors


_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MAC_RE = re.compile(r"\b((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})\b")
_ON_IFACE_RE = re.compile(r"\bon\s+(\S+)")


def parse_arp_command(text: str) -> list[Neighbor]:
    """Interpreta ``arp -an`` (macOS) e ``arp -a`` (Windows)."""
    neighbors = []
    for line in text.splitlines():
        ip_match, mac_match = _IPV4_RE.search(line), _MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        mac = normalize_mac(mac_match.group(1))
        if not mac:
            continue
        iface = _ON_IFACE_RE.search(line)
        neighbors.append(Neighbor(ip_match.group(1), mac, "UNKNOWN", iface.group(1) if iface else None))
    return neighbors


def read_neighbors(system: str, interface: Optional[str] = None) -> list[Neighbor]:
    """Lê a tabela de vizinhos do sistema, filtrando pela interface quando possível."""
    neighbors: list[Neighbor] = []
    if system == "Linux":
        proc = run_command(["ip", "-4", "neigh", "show"])
        if proc is not None and proc.returncode == 0:
            neighbors = parse_ip_neigh(proc.stdout)
        else:
            try:
                with open("/proc/net/arp", encoding="utf-8") as handle:
                    neighbors = parse_proc_net_arp(handle.read())
            except OSError:
                neighbors = []
    elif system in ("Darwin", "Windows"):
        proc = run_command(["arp", "-an" if system == "Darwin" else "-a"], timeout=5)
        neighbors = parse_arp_command(proc.stdout) if proc else []
    return [n for n in neighbors if interface is None or n.interface in (None, interface)]


def trigger_neighbor_resolution(targets: list[str]) -> int:
    """Envia um datagrama UDP vazio a cada alvo para o kernel resolver o ARP.

    Não espera resposta; serve para popular a tabela de vizinhos sem root.
    Retorna quantos datagramas foram enviados.
    """
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        for ip in targets:
            try:
                sock.sendto(b"\x00", (ip, _TRIGGER_PORT))
                sent += 1
            except OSError:
                continue
    return sent


# --------------------------------------------------------------------------
# ICMP
# --------------------------------------------------------------------------
def icmp_checksum(data: bytes) -> int:
    """Checksum de 16 bits usado pelo ICMP."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo_request(identifier: int, sequence: int, payload: bytes = b"netwatch") -> bytes:
    """Monta um ICMP Echo Request."""
    header = struct.pack("!BBHHH", 8, 0, 0, identifier, sequence)
    checksum = icmp_checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, checksum, identifier, sequence) + payload


def is_echo_reply(data: bytes) -> bool:
    """Verifica se os bytes são um ICMP Echo Reply (com ou sem cabeçalho IP)."""
    if data and data[0] >> 4 == 4:
        header_len = (data[0] & 0x0F) * 4
        data = data[header_len:]
    return len(data) >= 8 and data[0] == 0


def icmp_socket_available() -> bool:
    """True se for possível enviar ICMP sem root (socket "ping" do kernel)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return False
    sock.close()
    return True


def icmp_ping(ip: str, timeout: float) -> PingResult:
    """Ping ICMP via socket de datagrama (Linux/macOS, geralmente sem root)."""
    packet = build_echo_request(os.getpid() & 0xFFFF, 1)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError as exc:
        raise ProbeUnavailable(f"ICMP indisponível: {exc}") from exc
    with sock:
        start = time.perf_counter()
        try:
            sock.sendto(packet, (ip, 0))
        except OSError:
            return PingResult(False, None)
        deadline = start + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return PingResult(False, None)
            sock.settimeout(remaining)
            try:
                data, address = sock.recvfrom(1024)
            except OSError:  # timeout, host inalcançável, etc.
                return PingResult(False, None)
            if address[0] == ip and is_echo_reply(data):
                return PingResult(True, (time.perf_counter() - start) * 1000)


_LATENCY_RE = re.compile(r"(?:time|tempo|zeit|temps)\s*[=<]\s*([\d.,]+)\s*ms", re.I)


def parse_ping_output(text: str, returncode: int, system: str) -> PingResult:
    """Interpreta a saída do comando ``ping`` do sistema."""
    alive = returncode == 0
    if system == "Windows":  # ping.exe retorna 0 mesmo com "host inalcançável"
        alive = alive and "ttl" in text.lower()
    if not alive:
        return PingResult(False, None)
    match = _LATENCY_RE.search(text)
    return PingResult(True, float(match.group(1).replace(",", ".")) if match else None)


def command_ping(ip: str, timeout: float, system: str) -> PingResult:
    """Ping usando o comando ``ping`` do sistema (alternativa quando o ICMP direto não existe)."""
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif system == "Darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout))), ip]
    proc = run_command(cmd, timeout=timeout + 2)
    if proc is None:
        return PingResult(False, None)
    return parse_ping_output(proc.stdout, proc.returncode, system)


# --------------------------------------------------------------------------
# ARP direto (Linux, requer root / CAP_NET_RAW)
# --------------------------------------------------------------------------
def build_arp_request(src_mac: bytes, src_ip: str, dst_ip: str) -> bytes:
    """Monta um quadro Ethernet com um ARP Request (broadcast), com padding de 60 bytes."""
    ethernet = b"\xff" * 6 + src_mac + struct.pack("!H", ETH_P_ARP)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + src_mac + socket.inet_aton(src_ip) \
        + b"\x00" * 6 + socket.inet_aton(dst_ip)
    return (ethernet + arp).ljust(60, b"\x00")


def parse_arp_frame(frame: bytes) -> Optional[ArpPacket]:
    """Extrai os campos de um quadro Ethernet que contém ARP IPv4."""
    if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != ETH_P_ARP:
        return None
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", frame[14:22])
    if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
        return None
    sender_mac = normalize_mac(frame[22:28].hex())
    if sender_mac is None:
        return None
    return ArpPacket(op, sender_mac, socket.inet_ntoa(frame[28:32]),
                     frame[32:38].hex().upper(), socket.inet_ntoa(frame[38:42]))


def _send_arp_requests(sock: socket.socket, src_mac: bytes, src_ip: str, targets: list[str]) -> None:
    for index, ip in enumerate(targets):
        try:
            sock.send(build_arp_request(src_mac, src_ip, ip))
        except OSError:
            continue
        if index % 64 == 63:
            time.sleep(0.005)  # não despejar centenas de quadros de uma vez


def _collect_arp_replies(sock: socket.socket, own_ip: str, wanted: set[str],
                         found: dict[str, str], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            return
        try:
            frame = sock.recv(2048)
        except OSError:
            return
        packet = parse_arp_frame(frame)
        if packet and packet.op == 2 and packet.target_ip == own_ip and packet.sender_ip in wanted:
            found[packet.sender_ip] = packet.sender_mac


def arp_sweep(interface: str, src_mac: str, src_ip: str, targets: list[str],
              timeout: float, rounds: int = 2) -> dict[str, str]:
    """Pergunta "quem tem este IP?" para cada alvo e coleta as respostas.

    Retorna ``{ip: mac}`` dos hosts que responderam. É a técnica mais precisa
    para saber quem está online (todo host IPv4 da LAN precisa responder ao
    ARP, mesmo bloqueando ping), mas exige root/CAP_NET_RAW.

    Raises:
        ProbeUnavailable: sem suporte (não-Linux) ou sem permissão.
    """
    if not hasattr(socket, "AF_PACKET"):
        raise ProbeUnavailable("ARP direto só está disponível no Linux.")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
        sock.bind((interface, ETH_P_ARP))
    except PermissionError as exc:
        raise ProbeUnavailable("permissão insuficiente (requer root ou CAP_NET_RAW)") from exc
    except OSError as exc:
        raise ProbeUnavailable(f"não foi possível abrir o socket ARP: {exc}") from exc

    mac_bytes = bytes.fromhex(src_mac.replace(":", ""))
    wanted = set(targets)
    found: dict[str, str] = {}
    with sock:
        for _ in range(rounds):
            pending = [ip for ip in targets if ip not in found]
            if not pending:
                break
            _send_arp_requests(sock, mac_bytes, src_ip, pending)
            _collect_arp_replies(sock, src_ip, wanted, found, timeout)
    return found
