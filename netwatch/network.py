"""Detecção da interface ativa, gateway e cálculo da sub-rede local.

No Linux tudo é feito só com a biblioteca padrão (``/proc/net/route``,
``ioctl`` e ``/sys/class/net``). No macOS e no Windows a detecção é feita com
comandos do sistema e a biblioteca ``psutil``.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, NamedTuple, Optional

from .utils import current_os, normalize_mac, run_command

SYSFS_NET = Path("/sys/class/net")
PROC_ROUTE = Path("/proc/net/route")
PROC_IF_INET6 = Path("/proc/net/if_inet6")

_SIOCGIFADDR = 0x8915
_SIOCGIFNETMASK = 0x891B
_RTF_UP = 0x1
_VIRTUAL_PREFIXES = ("docker", "veth", "virbr", "vboxnet", "vmnet")
_TUNNEL_PREFIXES = ("tun", "tap", "wg", "ppp", "tailscale", "zt")


class NetworkError(Exception):
    """Falha ao detectar a rede local (mensagem pronta para o usuário)."""


@dataclass(frozen=True)
class NetworkInfo:
    """Resumo da rede IPv4 à qual o computador está conectado."""

    interface: str
    ip: str
    netmask: str
    network: ipaddress.IPv4Network
    gateway: Optional[str]
    mac: Optional[str]
    connection_type: str

    @property
    def cidr(self) -> str:
        """Sub-rede em notação CIDR, ex.: ``192.168.1.0/24``."""
        return str(self.network)


class RouteEntry(NamedTuple):
    """Linha da tabela de rotas IPv4."""

    interface: str
    destination: str
    gateway: str
    flags: int
    metric: int
    mask: str


class ScanPlan(NamedTuple):
    """Hosts que serão sondados e a sub-rede efetivamente varrida."""

    targets: list[str]
    network: ipaddress.IPv4Network
    truncated: bool


# --------------------------------------------------------------------------
# Cálculos de IP
# --------------------------------------------------------------------------
def compute_network(ip: str, netmask: str) -> ipaddress.IPv4Network:
    """Calcula a sub-rede a partir do IP local e da máscara."""
    try:
        return ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
    except ValueError as exc:
        raise NetworkError(f"Endereço ou máscara inválidos: {ip}/{netmask}") from exc


def _host_count(network: ipaddress.IPv4Network) -> int:
    return network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2


def plan_scan(network: ipaddress.IPv4Network, own_ip: str, max_hosts: int) -> ScanPlan:
    """Lista os IPs a sondar, limitando redes muito grandes.

    Se a rede tiver mais de ``max_hosts`` hosts, a varredura fica restrita à
    menor sub-rede dentro do limite que contém o IP local (``truncated=True``).
    """
    effective = network
    while effective.prefixlen < 32 and _host_count(effective) > max_hosts:
        effective = ipaddress.IPv4Network((own_ip, effective.prefixlen + 1), strict=False)
    targets = [str(host) for host in effective.hosts() if str(host) != own_ip]
    return ScanPlan(targets, effective, effective != network)


# --------------------------------------------------------------------------
# Linux
# --------------------------------------------------------------------------
def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _hex_to_ip(value: str) -> str:
    return socket.inet_ntoa(struct.pack("<L", int(value, 16)))


def parse_proc_net_route(text: str) -> list[RouteEntry]:
    """Interpreta o conteúdo de ``/proc/net/route``."""
    entries: list[RouteEntry] = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            entries.append(RouteEntry(
                interface=fields[0], destination=_hex_to_ip(fields[1]),
                gateway=_hex_to_ip(fields[2]), flags=int(fields[3], 16),
                metric=int(fields[6]), mask=_hex_to_ip(fields[7]),
            ))
        except (ValueError, struct.error):
            continue
    return entries


def pick_default_route(entries: list[RouteEntry], preferred: Optional[str] = None) -> Optional[RouteEntry]:
    """Escolhe a rota padrão de menor métrica (opcionalmente de uma interface)."""
    candidates = [
        e for e in entries
        if e.destination == "0.0.0.0" and e.mask == "0.0.0.0" and e.flags & _RTF_UP
        and (preferred is None or e.interface == preferred)
    ]
    return min(candidates, key=lambda e: e.metric) if candidates else None


def classify_interface(name: str, sysfs_root: Path = SYSFS_NET) -> str:
    """Classifica a interface: Wi-Fi, Ethernet, Bridge, VPN/Túnel, Virtual."""
    base = sysfs_root / name
    if (base / "wireless").exists() or (base / "phy80211").exists():
        return "Wi-Fi"
    if name.startswith(_VIRTUAL_PREFIXES):
        return "Virtual"
    if (base / "bridge").exists() or name.startswith("br-"):
        return "Bridge"
    if (base / "tun_flags").exists() or name.startswith(_TUNNEL_PREFIXES):
        return "VPN/Túnel"
    if (base / "device").exists() or name.startswith(("eth", "en")):
        return "Ethernet"
    return "desconhecido"


def list_interfaces(sysfs_root: Path = SYSFS_NET, only_up: bool = False) -> list[str]:
    """Interfaces de rede do Linux (sem ``lo``); opcionalmente só as ativas."""
    try:
        names = sorted(p.name for p in sysfs_root.iterdir())
    except OSError:
        return []
    result = []
    for name in names:
        if name == "lo":
            continue
        if only_up and _read_text(sysfs_root / name / "operstate").strip() not in ("up", "unknown"):
            continue
        result.append(name)
    return result


def _ioctl_ipv4(interface: str, request: int) -> str:
    import fcntl  # somente Linux

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        packed = fcntl.ioctl(sock.fileno(), request, struct.pack("256s", interface.encode()[:15]))
    return socket.inet_ntoa(packed[20:24])


def linux_interface_details(interface: str, sysfs_root: Path = SYSFS_NET) -> Optional[tuple[str, str, Optional[str]]]:
    """Retorna ``(ip, máscara, mac)`` da interface, ou ``None`` sem IPv4."""
    try:
        ip = _ioctl_ipv4(interface, _SIOCGIFADDR)
        mask = _ioctl_ipv4(interface, _SIOCGIFNETMASK)
    except (OSError, ImportError):
        return None
    mac = normalize_mac(_read_text(sysfs_root / interface / "address").strip())
    return ip, mask, mac


def has_global_ipv6(interface: str, if_inet6_text: str) -> bool:
    """Verifica, em ``/proc/net/if_inet6``, se há IPv6 não link-local na interface."""
    for line in if_inet6_text.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[5] == interface and not parts[0].lower().startswith("fe80"):
            return True
    return False


def _no_ipv4_message(interface: str) -> str:
    if has_global_ipv6(interface, _read_text(PROC_IF_INET6)):
        return (f"A interface '{interface}' só tem IPv6. O NetWatch monitora redes IPv4; "
                "verifique se o DHCP IPv4 do roteador está ativo.")
    return (f"A interface '{interface}' não tem endereço IPv4. "
            "O Wi-Fi/cabo está conectado? Aguarde o DHCP ou reconecte à rede.")


def _fallback_interface(details: Optional[Callable[[str], Optional[tuple]]] = None) -> Optional[str]:
    """Sem rota padrão: escolhe a melhor interface ativa que tenha IPv4."""
    lookup = details or linux_interface_details
    rank = {"Wi-Fi": 0, "Ethernet": 1}
    usable = [n for n in list_interfaces(only_up=True) if lookup(n)]
    if not usable:
        return None
    return min(usable, key=lambda n: rank.get(classify_interface(n), 2))


def _detect_linux(preferred: Optional[str]) -> NetworkInfo:
    route = pick_default_route(parse_proc_net_route(_read_text(PROC_ROUTE)), preferred)
    if preferred:
        if preferred not in list_interfaces():
            available = ", ".join(list_interfaces()) or "nenhuma"
            raise NetworkError(f"Interface '{preferred}' não encontrada. Interfaces disponíveis: {available}.")
        interface = preferred
    elif route:
        interface = route.interface
    else:
        fallback = _fallback_interface()
        if fallback is None:
            raise NetworkError("Nenhuma interface de rede ativa com IPv4 foi encontrada. "
                               "Verifique se o Wi-Fi ou o cabo de rede está conectado.")
        interface = fallback
    details = linux_interface_details(interface)
    if details is None:
        raise NetworkError(_no_ipv4_message(interface))
    ip, mask, mac = details
    gateway = route.gateway if route else None
    return NetworkInfo(interface, ip, mask, compute_network(ip, mask), gateway, mac, classify_interface(interface))


# --------------------------------------------------------------------------
# macOS e Windows (melhor esforço; requer psutil)
# --------------------------------------------------------------------------
def classify_by_name(name: str, hardware_ports: Optional[dict[str, str]] = None) -> str:
    """Classificação aproximada pelo nome (ou porta de hardware no macOS)."""
    if hardware_ports and name in hardware_ports:
        port = hardware_ports[name].lower()
        if "wi-fi" in port or "airport" in port:
            return "Wi-Fi"
        if "ethernet" in port or "lan" in port:
            return "Ethernet"
    lowered = name.lower()
    if any(token in lowered for token in ("wi-fi", "wifi", "wlan", "wireless", "sem fio")):
        return "Wi-Fi"
    if "ethernet" in lowered:
        return "Ethernet"
    return "desconhecido"


def parse_route_print(text: str) -> list[tuple[str, str, int]]:
    """Extrai ``(gateway, ip_local, métrica)`` das rotas padrão do ``route print``."""
    pattern = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)", re.M)
    return [(m.group(1), m.group(2), int(m.group(3))) for m in pattern.finditer(text)]


def parse_macos_default_route(text: str) -> tuple[Optional[str], Optional[str]]:
    """Extrai ``(interface, gateway)`` da saída de ``route -n get default``."""
    interface = gateway = None
    for line in text.splitlines():
        key, _, value = line.strip().partition(":")
        if key == "interface":
            interface = value.strip()
        elif key == "gateway":
            gateway = value.strip()
    return interface, gateway


def _psutil_module():
    try:
        import psutil
    except ImportError as exc:
        raise NetworkError("Neste sistema é necessário o pacote 'psutil'. Instale com: pip install psutil") from exc
    return psutil


def _psutil_details(psutil, interface: str) -> Optional[tuple[str, str, Optional[str]]]:
    ip = mask = mac = None
    for addr in psutil.net_if_addrs().get(interface, []):
        if addr.family == socket.AF_INET:
            ip, mask = addr.address, addr.netmask
        elif addr.family == psutil.AF_LINK:
            mac = normalize_mac(addr.address)
    return (ip, mask, mac) if ip and mask else None


def _macos_hardware_ports() -> dict[str, str]:
    proc = run_command(["networksetup", "-listallhardwareports"])
    ports: dict[str, str] = {}
    current = ""
    for line in (proc.stdout if proc else "").splitlines():
        if line.startswith("Hardware Port:"):
            current = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and current:
            ports[line.split(":", 1)[1].strip()] = current
    return ports


def _detect_psutil_based(preferred: Optional[str], system: str) -> NetworkInfo:
    psutil = _psutil_module()
    ports: dict[str, str] = {}
    interface: Optional[str] = None
    gateway: Optional[str] = None
    if system == "Darwin":
        proc = run_command(["route", "-n", "get", "default"])
        interface, gateway = parse_macos_default_route(proc.stdout if proc else "")
        ports = _macos_hardware_ports()
    else:
        proc = run_command(["route", "print", "-4", "0.0.0.0"], timeout=5)
        routes = sorted(parse_route_print(proc.stdout if proc else ""), key=lambda r: r[2])
        if routes:
            gateway, local_ip = routes[0][0], routes[0][1]
            for name, addrs in psutil.net_if_addrs().items():
                if any(a.family == socket.AF_INET and a.address == local_ip for a in addrs):
                    interface = name
                    break
    if preferred:
        interface = preferred
    if not interface:
        raise NetworkError("Nenhuma interface de rede ativa foi encontrada. Verifique a conexão Wi-Fi/cabo.")
    details = _psutil_details(psutil, interface)
    if details is None:
        raise NetworkError(f"A interface '{interface}' não tem endereço IPv4 ou não existe.")
    ip, mask, mac = details
    return NetworkInfo(interface, ip, mask, compute_network(ip, mask), gateway, mac,
                       classify_by_name(interface, ports))


# --------------------------------------------------------------------------
# API pública
# --------------------------------------------------------------------------
def detect_network(preferred: Optional[str] = None, system: Optional[str] = None) -> NetworkInfo:
    """Descobre interface, IP, máscara, gateway, sub-rede e MAC locais.

    Raises:
        NetworkError: sem rede ativa, interface inexistente, rede só IPv6 etc.
    """
    system = system or current_os()
    if system == "Linux":
        return _detect_linux(preferred)
    if system in ("Darwin", "Windows"):
        return _detect_psutil_based(preferred, system)
    raise NetworkError(f"Sistema operacional não suportado: {system}")
