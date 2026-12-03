"""Varredura da rede local combinando ARP, ICMP e a tabela de vizinhos."""

from __future__ import annotations

import ipaddress
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .config import Config
from .network import NetworkInfo, plan_scan
from .probes import (
    Neighbor,
    PingResult,
    ProbeUnavailable,
    arp_sweep,
    command_ping,
    icmp_ping,
    icmp_socket_available,
    read_neighbors,
    trigger_neighbor_resolution,
)
from .utils import current_os, is_admin

_CONFIRMING_STATES = {"REACHABLE"}


@dataclass(frozen=True)
class Observation:
    """O que a varredura (ou o próprio computador) sabe sobre um IP."""

    ip: str
    mac: Optional[str]
    confirmed: bool
    methods: tuple[str, ...]
    latency_ms: Optional[float] = None
    hostname: Optional[str] = None


@dataclass
class ScanResult:
    """Resultado de uma varredura completa."""

    observations: list[Observation]
    duration: float
    method: str
    truncated_to: Optional[str] = None
    notes: list[str] = field(default_factory=list)


def combine_observations(
    targets: Iterable[str],
    pings: dict[str, PingResult],
    neighbors: Iterable[Neighbor],
    arp_replies: dict[str, str],
) -> list[Observation]:
    """Junta as evidências de cada técnica em uma observação por IP.

    Um host é *confirmado* se respondeu ao ARP direto, respondeu ao ping ou
    está como ``REACHABLE`` na tabela de vizinhos. Uma entrada antiga
    (``STALE``, ``DELAY``...) indica só que o host já foi visto; ela gera uma
    observação *não confirmada* e nunca é tratada como prova de presença.
    """
    by_ip = {n.ip: n for n in neighbors if n.usable}
    observations = []
    for ip in sorted(set(targets), key=lambda value: int(ipaddress.IPv4Address(value))):
        ping, neighbor, arp_mac = pings.get(ip), by_ip.get(ip), arp_replies.get(ip)
        methods: list[str] = []
        confirmed = False
        if arp_mac:
            methods.append("arp")
            confirmed = True
        if ping and ping.alive:
            methods.append("icmp")
            confirmed = True
        if neighbor:
            if neighbor.state in _CONFIRMING_STATES:
                methods.append("vizinho")
                confirmed = True
            else:
                methods.append("cache")
        if not methods:
            continue
        mac = arp_mac or (neighbor.mac if neighbor else None)
        latency = ping.latency_ms if ping and ping.alive else None
        observations.append(Observation(ip, mac, confirmed, tuple(methods), latency))
    return observations


class Scanner:
    """Executa varreduras da rede, escolhendo a melhor técnica disponível."""

    def __init__(self, config: Config, logger: logging.Logger, system: Optional[str] = None,
                 privileged: Optional[bool] = None) -> None:
        self.config = config
        self.logger = logger
        self.system = system or current_os()
        self.privileged = is_admin() if privileged is None else privileged
        self._icmp_socket = icmp_socket_available()
        self._raw_arp_failed = False
        self._notes_logged: set[str] = set()

    # ---------------------------------------------------------------- público
    def scan(self, info: NetworkInfo) -> ScanResult:
        """Varre a sub-rede de ``info`` e retorna as observações encontradas."""
        started = time.monotonic()
        plan = plan_scan(info.network, info.ip, self.config.max_hosts)
        notes: list[str] = []
        truncated_to = str(plan.network) if plan.truncated else None
        if plan.truncated:
            notes.append(f"Rede {info.cidr} é grande: varrendo apenas {plan.network} "
                         f"(limite max_hosts={self.config.max_hosts}).")

        observations: Optional[list[Observation]] = None
        method = ""
        if self.privileged and not self._raw_arp_failed and info.mac:
            try:
                observations = self._scan_raw_arp(info, plan.targets)
                method = "ARP direto + ICMP"
            except ProbeUnavailable as exc:
                self._raw_arp_failed = True
                notes.append(f"ARP direto indisponível ({exc}); usando ICMP + tabela ARP.")
        if observations is None:
            observations = self._scan_unprivileged(info, plan.targets)
            method = "ICMP + tabela ARP" if self._icmp_socket else "ping do sistema + tabela ARP"
            if not self.privileged:
                notes.append("Modo sem privilégios: algumas informações de rede podem exigir privilégios "
                             "administrativos. Execute com sudo para usar ARP direto (mais preciso).")
            if not self._icmp_socket:
                notes.append("ICMP direto indisponível sem privilégios; usando o comando 'ping' "
                             "apenas nos hosts já conhecidos pela tabela ARP.")
        for note in notes:
            if note not in self._notes_logged:
                self._notes_logged.add(note)
                self.logger.info("Nota da varredura: %s", note)
        return ScanResult(observations, time.monotonic() - started, method, truncated_to, notes)

    # --------------------------------------------------------------- internos
    def _scan_raw_arp(self, info: NetworkInfo, targets: list[str]) -> list[Observation]:
        replies = arp_sweep(info.interface, info.mac or "", info.ip, targets,
                            timeout=self.config.timeout)
        pings = self._ping_many(list(replies))
        return combine_observations(targets, pings, [], replies)

    def _scan_unprivileged(self, info: NetworkInfo, targets: list[str]) -> list[Observation]:
        trigger_neighbor_resolution(targets)
        if self._icmp_socket:
            pings = self._ping_many(targets)
            neighbors = read_neighbors(self.system, info.interface)
        else:
            time.sleep(min(0.5, self.config.timeout))  # tempo para o ARP resolver
            neighbors = read_neighbors(self.system, info.interface)
            known = {n.ip for n in neighbors if n.usable}
            pings = self._ping_many([ip for ip in targets if ip in known])
            neighbors = read_neighbors(self.system, info.interface)
        return combine_observations(targets, pings, neighbors, {})

    def _ping_many(self, ips: list[str]) -> dict[str, PingResult]:
        """Faz ping em vários IPs com concorrência limitada."""
        if not ips:
            return {}
        workers = max(1, min(self.config.max_workers, len(ips)))
        if not self._icmp_socket:
            workers = min(workers, 8)  # evita muitos processos 'ping' simultâneos
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ping") as pool:
            results = pool.map(self._ping_one, ips)
            return dict(zip(ips, results))

    def _ping_one(self, ip: str) -> PingResult:
        try:
            if self._icmp_socket:
                return icmp_ping(ip, self.config.timeout)
            return command_ping(ip, self.config.timeout, self.system)
        except ProbeUnavailable:
            self._icmp_socket = False
            return PingResult(False, None)
