"""Orquestra descoberta, enriquecimento (fabricante/nome), histórico e eventos.

É a camada entre os módulos de baixo nível (scanner, tracker, banco de dados)
e a interface: a CLI e o terminal só conversam com :class:`Monitor`.
"""

from __future__ import annotations

import dataclasses
import logging
import socket
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .config import Config
from .database import DatabaseError, HistoryDB
from .devices import Device, DeviceEvent, DeviceTracker, EventKind, Status
from .network import NetworkError, NetworkInfo, detect_network
from .oui import OuiDatabase
from .resolver import HostnameResolver, clean_hostname
from .scanner import Observation, Scanner
from .utils import is_locally_administered, mask_mac

HOSTNAME_RETRY_SECONDS = 120.0
NAME_WORKERS = 16
EVENT_LOG_SIZE = 50

_EVENT_LOG_TEXT = {
    EventKind.NEW: "Novo dispositivo detectado",
    EventKind.LOST: "Dispositivo não detectado",
    EventKind.BACK: "Dispositivo voltou a responder",
}


@dataclass
class ScanReport:
    """Resumo de uma varredura concluída."""

    events: list[DeviceEvent]
    duration: float
    method: str
    notes: list[str]
    finished_at: float
    found: int


class Monitor:
    """Executa varreduras e mantém o estado dos dispositivos da rede local.

    Pode ser usado a partir de várias threads: :meth:`scan_once` roda em uma
    thread de trabalho enquanto a interface lê o estado pelos métodos de
    consulta. Duas varreduras nunca rodam ao mesmo tempo.
    """

    def __init__(self, config: Config, logger: logging.Logger, history_path: Path,
                 interface: Optional[str] = None, oui_path: Optional[Path] = None) -> None:
        self.config = config
        self.logger = logger
        self.history_path = history_path
        self.oui_path = oui_path
        self.preferred_interface = interface
        self.scanner = Scanner(config, logger)
        self.info: Optional[NetworkInfo] = None
        self.tracker = DeviceTracker(config.miss_tolerance)
        self.error: Optional[str] = None
        self.last_report: Optional[ScanReport] = None
        self.last_scan_at: Optional[float] = None
        self.scan_count = 0
        self._warnings: list[str] = []
        self._network_notes: list[str] = []
        self._events: deque[DeviceEvent] = deque(maxlen=EVENT_LOG_SIZE)
        self._state_lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._history: Optional[HistoryDB] = None
        self._history_failed = False
        self._oui: Optional[OuiDatabase] = None
        self._oui_failed = False
        self._last_logged_found: Optional[int] = None

    # ------------------------------------------------------------------ rede
    def connect(self) -> NetworkInfo:
        """Detecta a rede local (interface, IP, máscara, gateway, MAC).

        Raises:
            NetworkError: sem rede ativa, interface inexistente, rede só IPv6...
        """
        return self._refresh_network()

    def _refresh_network(self) -> NetworkInfo:
        info = detect_network(self.preferred_interface)
        previous = self.info
        if previous is None or (info.interface, info.cidr) != (previous.interface, previous.cidr):
            self._adopt_network(info)
        else:
            self.info = info
        return info

    def _adopt_network(self, info: NetworkInfo) -> None:
        """Passa a monitorar ``info`` (início, ou troca de rede durante a execução)."""
        self.info = info
        self.tracker = DeviceTracker(self.config.miss_tolerance, self._load_known(info.cidr))
        self._network_notes = []
        if info.gateway is None:
            self._network_notes.append("Rede sem gateway padrão: o computador pode não ter acesso à internet, "
                                       "mas os dispositivos da rede local continuam sendo detectados.")
        self.logger.info("Interface detectada: %s (%s)", info.interface, info.connection_type)
        self.logger.info("Rede detectada: %s (gateway: %s)", info.cidr, info.gateway or "nenhum")

    # ------------------------------------------------------- recursos opcionais
    def _warn(self, message: str) -> None:
        if message not in self._warnings:
            self._warnings = [*self._warnings, message]
            self.logger.warning(message)

    def _get_history(self) -> Optional[HistoryDB]:
        """Abre o banco de histórico sob demanda; ``None`` se desativado ou com erro."""
        if not self.config.history_enabled or self._history_failed:
            return None
        if self._history is None:
            try:
                self._history = HistoryDB(self.history_path)
            except DatabaseError as exc:
                self._history_failed = True
                self._warn(f"Histórico desativado: {exc}.")
        return self._history

    def _get_oui(self) -> Optional[OuiDatabase]:
        if not self.config.oui_enabled or self._oui_failed:
            return None
        if self._oui is None:
            try:
                self._oui = OuiDatabase.load(self.oui_path)
            except OSError as exc:
                self._oui_failed = True
                self._warn(f"Base de fabricantes (OUI) indisponível ({exc}); fabricantes ficarão desconhecidos.")
        return self._oui

    def _load_known(self, network: str) -> list[Device]:
        history = self._get_history()
        if history is None:
            return []
        try:
            return history.load_devices(network)
        except DatabaseError as exc:
            self._warn(f"Não foi possível ler o histórico: {exc}.")
            return []

    # -------------------------------------------------------------- varredura
    @property
    def scanning(self) -> bool:
        """True enquanto uma varredura está em andamento."""
        return self._scan_lock.locked()

    def scan_once(self) -> Optional[ScanReport]:
        """Faz uma varredura completa e atualiza o estado.

        Nunca levanta exceção: em caso de falha guarda a mensagem em
        :attr:`error` (e no log) e retorna ``None``. Também retorna ``None``
        quando já existe outra varredura em andamento.
        """
        if not self._scan_lock.acquire(blocking=False):
            return None
        report: Optional[ScanReport] = None
        try:
            report = self._scan_locked()
            self.error = None
        except NetworkError as exc:
            self.error = str(exc)
            self.logger.warning("Rede indisponível: %s", exc)
        except Exception as exc:  # noqa: BLE001 - uma falha não pode derrubar a interface
            self.error = f"Erro inesperado na varredura: {exc}"
            self.logger.exception("Erro inesperado na varredura")
        finally:
            self._scan_lock.release()
        return report

    def _scan_locked(self) -> ScanReport:
        info = self._refresh_network()
        result = self.scanner.scan(info)
        now = time.time()
        observations = [*result.observations, self._self_observation(info)]
        events = self.tracker.update(
            observations, now, self_ip=info.ip, gateway_ip=info.gateway,
            interface=info.interface, connection_type=info.connection_type)
        self._enrich_vendors()
        self._resolve_names(info, now)
        events = [self._with_hostname(event) for event in events]
        self._persist(info, events)
        self._record(events)

        found = len(self.found_devices())
        self._log_summary(found, result.method, result.duration)
        report = ScanReport(events, result.duration, result.method, list(result.notes), now, found)
        self.last_report, self.last_scan_at = report, now
        self.scan_count += 1
        return report

    @staticmethod
    def _self_observation(info: NetworkInfo) -> Observation:
        """O próprio computador: sempre presente, com o nome que ele mesmo informa."""
        return Observation(info.ip, info.mac, True, ("local",), None, clean_hostname(socket.gethostname()))

    # ---------------------------------------------------------- enriquecimento
    def _enrich_vendors(self) -> None:
        oui = self._get_oui()

        def apply(device: Device) -> None:
            if device.vendor_checked or device.mac is None:
                return
            device.mac_randomized = is_locally_administered(device.mac)
            if oui is None:
                return  # sem base: tenta de novo se o usuário ativar depois
            vendor = oui.lookup(device.mac)
            if vendor:
                device.manufacturer = vendor
            device.vendor_checked = True

        self.tracker.enrich(apply)

    def _resolve_names(self, info: NetworkInfo, now: float) -> None:
        """Descobre nomes (DNS, mDNS, NetBIOS) dos dispositivos que ainda não têm um."""
        if not self.config.hostname_resolution:
            return
        targets = self.tracker.hostname_targets(now, HOSTNAME_RETRY_SECONDS)
        if not targets:
            return
        resolver = HostnameResolver(self.config.timeout, gateway=info.gateway)
        workers = min(NAME_WORKERS, len(targets))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="name") as pool:
            names = list(pool.map(lambda target: self._safe_resolve(resolver, target[1]), targets))
        for (key, _), name in zip(targets, names):
            self.tracker.set_hostname(key, name, now)

    def _safe_resolve(self, resolver: HostnameResolver, ip: str) -> Optional[str]:
        try:
            return resolver.resolve(ip)
        except (OSError, ValueError) as exc:
            self.logger.debug("Falha ao resolver nome de %s: %s", ip, exc)
            return None

    def _with_hostname(self, event: DeviceEvent) -> DeviceEvent:
        """Completa o evento com o nome descoberto na mesma varredura."""
        if event.hostname:
            return event
        device = self.tracker.get(event.key)
        if device is not None and device.hostname:
            return dataclasses.replace(event, hostname=device.hostname)
        return event

    # ------------------------------------------------- histórico, eventos, log
    def _persist(self, info: NetworkInfo, events: list[DeviceEvent]) -> None:
        history = self._get_history()
        if history is None:
            return
        try:
            history.save_devices(info.cidr, self.tracker.snapshot())
            history.add_events(info.cidr, events)
        except DatabaseError as exc:
            self._warn(f"Erro ao gravar o histórico: {exc}.")

    def _record(self, events: list[DeviceEvent]) -> None:
        with self._state_lock:
            self._events.extend(events)
        for event in events:
            self.logger.info("%s: %s (MAC %s)", _EVENT_LOG_TEXT[event.kind], event.ip, mask_mac(event.mac))

    def _log_summary(self, found: int, method: str, duration: float) -> None:
        if found != self._last_logged_found:
            self._last_logged_found = found
            self.logger.info("Dispositivos encontrados: %d (%s, %.1fs)", found, method, duration)

    # ---------------------------------------------------------------- consulta
    @property
    def notes(self) -> list[str]:
        """Avisos persistentes (histórico, OUI, gateway) e notas da última varredura."""
        report = self.last_report
        return [*self._warnings, *self._network_notes, *(report.notes if report else [])]

    def devices(self) -> list[Device]:
        """Todos os dispositivos conhecidos (online, desconhecidos e ausentes)."""
        return self.tracker.snapshot()

    def found_devices(self) -> list[Device]:
        """Dispositivos presentes na rede agora (todos exceto os ausentes)."""
        return [d for d in self.tracker.snapshot() if d.status != Status.OFFLINE]

    def counts(self) -> dict[str, int]:
        """Contagem por estado e total."""
        return self.tracker.counts()

    @property
    def new_count(self) -> int:
        """Quantos dispositivos novos apareceram desde o início da sessão."""
        return self.tracker.new_count

    def session_events(self, limit: int = EVENT_LOG_SIZE) -> list[DeviceEvent]:
        """Eventos desta sessão, do mais recente para o mais antigo."""
        with self._state_lock:
            return list(reversed(self._events))[:limit]

    def history_events(self, limit: int = 20) -> list[DeviceEvent]:
        """Eventos persistidos (várias sessões); usa os da sessão se não houver banco."""
        history = self._history if self.config.history_enabled else None
        if history is not None and self.info is not None:
            try:
                return history.recent_events(self.info.cidr, limit)
            except DatabaseError as exc:
                self._warn(f"Erro ao ler o histórico: {exc}.")
        return self.session_events(limit)

    def close(self) -> None:
        """Libera o banco de dados."""
        if self._history is not None:
            self._history.close()
            self._history = None
