"""Modelo de dispositivo e rastreamento de estado entre varreduras."""

from __future__ import annotations

import dataclasses
import ipaddress
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable, Optional

from .scanner import Observation


class Status(str, Enum):
    """Estado de um dispositivo."""

    ONLINE = "ONLINE"
    UNKNOWN = "UNKNOWN"
    OFFLINE = "OFFLINE"


class EventKind(str, Enum):
    """Tipo de evento de presença."""

    NEW = "new"
    LOST = "lost"
    BACK = "back"


@dataclass
class Device:
    """Um dispositivo visto na rede."""

    key: str
    ip: str
    mac: Optional[str]
    first_seen: float
    last_seen: float
    status: Status = Status.UNKNOWN
    hostname: Optional[str] = None
    manufacturer: Optional[str] = None
    mac_randomized: bool = False
    latency_ms: Optional[float] = None
    interface: Optional[str] = None
    connection_type: Optional[str] = None
    times_seen: int = 0
    misses: int = 0
    methods: tuple[str, ...] = ()
    is_self: bool = False
    is_gateway: bool = False
    announced: bool = field(default=False, repr=False)
    name_checked: float = field(default=0.0, repr=False)
    vendor_checked: bool = field(default=False, repr=False)


@dataclass
class DeviceEvent:
    """Evento de aparecimento, desaparecimento ou retorno de um dispositivo."""

    kind: EventKind
    timestamp: float
    key: str
    ip: str
    mac: Optional[str]
    hostname: Optional[str] = None


def device_key(mac: Optional[str], ip: str) -> str:
    """Identidade estável do dispositivo: o MAC quando existe, senão o IP."""
    return mac if mac else f"ip:{ip}"


def sort_devices(devices: Iterable[Device]) -> list[Device]:
    """Ordena: online, desconhecidos, offline; dentro de cada grupo, por IP."""
    order = {Status.ONLINE: 0, Status.UNKNOWN: 1, Status.OFFLINE: 2}
    return sorted(devices, key=lambda d: (order[d.status], int(ipaddress.IPv4Address(d.ip))))


class DeviceTracker:
    """Mantém o estado dos dispositivos entre varreduras (thread-safe).

    Regras principais:

    * Um host só é *ONLINE* quando há evidência confirmada (ARP, ping ou
      vizinho ``REACHABLE``).
    * Depois de ONLINE, o dispositivo tolera ``miss_tolerance`` varreduras
      sem confirmação antes de mudar de estado, evitando falsos "offline"
      causados por um único ping perdido.
    * A primeira varredura de uma rede nova só estabelece a linha de base:
      não gera eventos de "novo dispositivo".
    """

    def __init__(self, miss_tolerance: int = 3, known: Iterable[Device] = ()) -> None:
        self._lock = threading.RLock()
        self._devices: dict[str, Device] = {}
        self._miss_tolerance = miss_tolerance
        self.new_count = 0
        self._scans = 0
        for device in known:
            device.status = Status.OFFLINE
            device.announced = True
            self._devices[device.key] = device
        self._baseline_done = bool(self._devices)

    # --------------------------------------------------------------- consulta
    def snapshot(self) -> list[Device]:
        """Cópia ordenada de todos os dispositivos."""
        with self._lock:
            return sort_devices(dataclasses.replace(d) for d in self._devices.values())

    def get(self, key: str) -> Optional[Device]:
        """Cópia do dispositivo com a chave informada."""
        with self._lock:
            device = self._devices.get(key)
            return dataclasses.replace(device) if device else None

    def counts(self) -> dict[str, int]:
        """Contagem por estado (``online``, ``unknown``, ``offline``, ``total``)."""
        with self._lock:
            statuses = [d.status for d in self._devices.values()]
        return {
            "online": statuses.count(Status.ONLINE),
            "unknown": statuses.count(Status.UNKNOWN),
            "offline": statuses.count(Status.OFFLINE),
            "total": len(statuses),
        }

    # ----------------------------------------------------------- atualização
    def update(self, observations: list[Observation], now: float, *, self_ip: str,
               gateway_ip: Optional[str], interface: str, connection_type: str) -> list[DeviceEvent]:
        """Aplica o resultado de uma varredura e retorna os eventos gerados."""
        events: list[DeviceEvent] = []
        with self._lock:
            seen: set[str] = set()
            for obs in observations:
                device, created = self._match_or_create(obs, now)
                seen.add(device.key)
                self._apply_observation(device, obs, now, created, events)
                device.interface, device.connection_type = interface, connection_type
                device.is_self = obs.ip == self_ip
                device.is_gateway = obs.ip == gateway_ip
                if not self._baseline_done:
                    device.announced = True
            self._mark_absent(seen, now, events)
            self._baseline_done = True
            self._scans += 1
        return events

    def _match_or_create(self, obs: Observation, now: float) -> tuple[Device, bool]:
        device = self._find(obs)
        if device is not None:
            return device, False
        key = device_key(obs.mac, obs.ip)
        device = Device(key=key, ip=obs.ip, mac=obs.mac, first_seen=now, last_seen=now)
        self._devices[key] = device
        return device, True

    def _find(self, obs: Observation) -> Optional[Device]:
        if obs.mac:
            device = self._devices.get(obs.mac)
            if device is None:  # antes só se conhecia o IP: promove a chave para o MAC
                device = self._devices.pop(f"ip:{obs.ip}", None)
                if device is not None:
                    device.key, device.mac = obs.mac, obs.mac
                    self._devices[obs.mac] = device
            return device
        for device in self._devices.values():
            if device.ip == obs.ip and device.status != Status.OFFLINE:
                return device
        return self._devices.get(f"ip:{obs.ip}")

    def _apply_observation(self, device: Device, obs: Observation, now: float,
                           created: bool, events: list[DeviceEvent]) -> None:
        previous = None if created else device.status
        device.ip = obs.ip
        device.mac = obs.mac or device.mac
        device.methods = obs.methods
        if obs.hostname:
            device.hostname = obs.hostname
        if obs.confirmed:
            device.status = Status.ONLINE
            device.misses = 0
            device.last_seen = now
            device.times_seen += 1
            device.latency_ms = obs.latency_ms
            if self._baseline_done and not device.announced:
                device.announced = True
                self.new_count += 1
                events.append(self._event(EventKind.NEW, device, now))
            elif previous == Status.OFFLINE and self._scans > 0:
                events.append(self._event(EventKind.BACK, device, now))
            return
        device.latency_ms = None
        device.misses += 1
        if created or previous == Status.OFFLINE:
            device.status = Status.UNKNOWN
        elif previous == Status.ONLINE and device.misses >= self._miss_tolerance:
            device.status = Status.UNKNOWN

    def _mark_absent(self, seen: set[str], now: float, events: list[DeviceEvent]) -> None:
        for key, device in list(self._devices.items()):
            if key in seen or device.status == Status.OFFLINE:
                continue
            device.misses += 1
            device.latency_ms = None
            device.methods = ()
            if device.misses < self._miss_tolerance:
                continue
            if device.times_seen == 0:  # nunca confirmado: era só uma entrada de cache
                del self._devices[key]
                continue
            device.status = Status.OFFLINE
            if device.announced:
                events.append(self._event(EventKind.LOST, device, now))

    @staticmethod
    def _event(kind: EventKind, device: Device, now: float) -> DeviceEvent:
        return DeviceEvent(kind, now, device.key, device.ip, device.mac, device.hostname)

    # -------------------------------------------------------------- enriquece
    def enrich(self, function: Callable[[Device], None]) -> None:
        """Aplica ``function`` a cada dispositivo sob o lock (ex.: fabricante)."""
        with self._lock:
            for device in self._devices.values():
                function(device)

    def set_hostname(self, key: str, hostname: Optional[str], now: float) -> None:
        """Registra o resultado de uma tentativa de descobrir o nome."""
        with self._lock:
            device = self._devices.get(key)
            if device is None:
                return
            device.name_checked = now
            if hostname:
                device.hostname = hostname

    def hostname_targets(self, now: float, retry_after: float) -> list[tuple[str, str]]:
        """``(chave, ip)`` de dispositivos presentes, sem nome e não tentados há pouco."""
        with self._lock:
            return [
                (d.key, d.ip) for d in self._devices.values()
                if d.hostname is None and not d.is_self and d.status != Status.OFFLINE
                and (d.name_checked == 0.0 or now - d.name_checked >= retry_after)
            ]
