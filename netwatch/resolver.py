"""Descoberta de nomes de host: DNS reverso, mDNS e NetBIOS.

Os nomes só são retornados quando o próprio dispositivo (ou o DNS/roteador da
rede) os informa. Nada é inventado.
"""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
import time
from pathlib import Path
from typing import Optional

LOCAL_SUFFIXES = (".local", ".lan", ".home", ".localdomain", ".home.arpa", ".internal")
_PTR = 12
_MAX_NAME_LENGTH = 63


# --------------------------------------------------------------------------
# Mensagens DNS
# --------------------------------------------------------------------------
def reverse_pointer(ip: str) -> str:
    """``192.168.1.5`` -> ``5.1.168.192.in-addr.arpa``."""
    return ".".join(reversed(str(ipaddress.IPv4Address(ip)).split("."))) + ".in-addr.arpa"


def build_ptr_query(name: str, txid: int, recursion: bool = True) -> bytes:
    """Monta uma consulta DNS do tipo PTR."""
    header = struct.pack("!HHHHHH", txid, 0x0100 if recursion else 0x0000, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", _PTR, 1)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Lê um nome DNS (com compressão); retorna ``(nome, próximo_offset)``."""
    labels: list[str] = []
    position, end, jumped, hops = offset, 0, False, 0
    while True:
        if position >= len(data):
            raise ValueError("nome DNS fora dos limites")
        length = data[position]
        if length == 0:
            position += 1
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise ValueError("ponteiro DNS truncado")
            if not jumped:
                end = position + 2
            jumped = True
            hops += 1
            if hops > 20:
                raise ValueError("loop de compressão DNS")
            position = ((length & 0x3F) << 8) | data[position + 1]
            continue
        if length & 0xC0:
            raise ValueError("rótulo DNS inválido")
        position += 1
        if position + length > len(data):
            raise ValueError("rótulo DNS truncado")
        labels.append(data[position:position + length].decode("utf-8", "replace"))
        position += length
    return ".".join(labels), (end if jumped else position)


def parse_ptr_response(data: bytes, expected_id: int) -> Optional[list[str]]:
    """Extrai os nomes PTR de uma resposta DNS.

    Retorna ``None`` se a mensagem não for a resposta esperada (ID diferente),
    lista vazia se não houver respostas, e levanta ``ValueError`` se estiver
    malformada.
    """
    if len(data) < 12:
        raise ValueError("mensagem DNS curta demais")
    txid, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", data[:12])
    if txid != expected_id or not flags & 0x8000:
        return None
    position = 12
    for _ in range(questions):
        _, position = _read_name(data, position)
        position += 4
    names: list[str] = []
    for _ in range(answers):
        _, position = _read_name(data, position)
        if position + 10 > len(data):
            raise ValueError("registro DNS truncado")
        rtype, _, _, rdlength = struct.unpack("!HHIH", data[position:position + 10])
        position += 10
        if rtype == _PTR:
            name, _ = _read_name(data, position)
            names.append(name)
        position += rdlength
    return names


def clean_hostname(raw: Optional[str]) -> Optional[str]:
    """Higieniza um nome recebido da rede (nunca confie em dados externos).

    Remove ponto final e sufixos locais comuns; descarta nomes vazios,
    reversos (``in-addr.arpa``), longos demais ou com caracteres de controle.
    """
    if not raw:
        return None
    name = raw.strip().rstrip(".")
    if not name or not name.isprintable() or len(name) > 253:
        return None
    lowered = name.lower()
    if lowered.endswith((".in-addr.arpa", ".ip6.arpa")):
        return None
    for suffix in LOCAL_SUFFIXES:
        if lowered.endswith(suffix) and len(name) > len(suffix):
            name = name[: -len(suffix)]
            break
    name = name.strip()
    return name[:_MAX_NAME_LENGTH * 2] if name else None


def query_ptr(ip: str, server: str, port: int, timeout: float) -> list[str]:
    """Pergunta ao servidor DNS (ou mDNS unicast) o nome PTR de ``ip``."""
    txid = random.randint(1, 0xFFFF)
    packet = build_ptr_query(reverse_pointer(ip), txid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(packet, (server, port))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return []
            sock.settimeout(remaining)
            try:
                data, address = sock.recvfrom(4096)
            except OSError:
                return []
            if address[0] != server:
                continue
            try:
                names = parse_ptr_response(data, txid)
            except ValueError:
                return []
            if names is not None:
                return names


# --------------------------------------------------------------------------
# NetBIOS (nome de máquinas Windows/Samba)
# --------------------------------------------------------------------------
def build_nbstat_query(txid: int) -> bytes:
    """Consulta NetBIOS "node status" (nome "*")."""
    header = struct.pack("!HHHHHH", txid, 0, 1, 0, 0, 0)
    return header + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack("!HH", 0x21, 1)


def parse_nbstat_response(data: bytes, expected_id: int) -> Optional[str]:
    """Extrai o nome de estação de trabalho (sufixo 0x00, único) da resposta."""
    try:
        txid, flags, questions, answers = struct.unpack("!HHHH", data[:8])
        if txid != expected_id or not flags & 0x8000 or answers < 1:
            return None
        position = 12
        for _ in range(questions):
            _, position = _read_name(data, position)
            position += 4
        _, position = _read_name(data, position)
        position += 10  # tipo, classe, TTL, tamanho
        count = data[position]
        position += 1
        for _ in range(count):
            entry = data[position:position + 18]
            if len(entry) < 18:
                return None
            name, suffix, name_flags = entry[:15], entry[15], struct.unpack("!H", entry[16:18])[0]
            position += 18
            if suffix == 0x00 and not name_flags & 0x8000:
                return name.decode("ascii", "ignore").strip() or None
    except (struct.error, ValueError, IndexError):
        return None
    return None


def query_netbios(ip: str, timeout: float, port: int = 137) -> Optional[str]:
    """Pergunta o nome NetBIOS de ``ip`` (UDP/137)."""
    txid = random.randint(1, 0xFFFF)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(build_nbstat_query(txid), (ip, port))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            try:
                data, address = sock.recvfrom(2048)
            except OSError:
                return None
            if address[0] == ip:
                name = parse_nbstat_response(data, txid)
                if name is not None:
                    return name


# --------------------------------------------------------------------------
# Resolvedor
# --------------------------------------------------------------------------
def parse_resolv_conf(text: str) -> list[str]:
    """Lista os servidores DNS IPv4 de um ``resolv.conf``."""
    servers = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                if ipaddress.ip_address(parts[1]).version == 4:
                    servers.append(parts[1])
            except ValueError:
                continue
    return servers


class HostnameResolver:
    """Obtém o nome de um IP consultando, em ordem, DNS, mDNS e NetBIOS."""

    def __init__(self, timeout: float = 1.0, gateway: Optional[str] = None,
                 nameservers: Optional[list[str]] = None) -> None:
        self.timeout = timeout
        servers = nameservers if nameservers is not None else self._system_nameservers()
        if gateway:
            servers = servers + [gateway]
        self.nameservers = list(dict.fromkeys(servers))[:3]

    @staticmethod
    def _system_nameservers() -> list[str]:
        try:
            return parse_resolv_conf(Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return []

    def resolve(self, ip: str) -> Optional[str]:
        """Retorna o nome do host ou ``None`` se a rede não o informar."""
        for method in (self._dns, self._mdns, self._netbios):
            try:
                name = clean_hostname(method(ip))
            except OSError:
                name = None
            if name:
                return name
        return None

    def _dns(self, ip: str) -> Optional[str]:
        for server in self.nameservers:
            names = query_ptr(ip, server, 53, self.timeout)
            if names:
                return names[0]
        return None

    def _mdns(self, ip: str) -> Optional[str]:
        names = query_ptr(ip, ip, 5353, min(self.timeout, 0.8))
        return names[0] if names else None

    def _netbios(self, ip: str) -> Optional[str]:
        return query_netbios(ip, min(self.timeout, 0.8))
