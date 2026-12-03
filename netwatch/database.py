"""Histórico local em SQLite (nada é enviado a servidores externos)."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Iterable, Optional

from .devices import Device, DeviceEvent, EventKind, Status
from .utils import ensure_owner

_MAX_EVENTS = 1000
_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    network      TEXT NOT NULL,
    key          TEXT NOT NULL,
    ip           TEXT NOT NULL,
    mac          TEXT,
    hostname     TEXT,
    manufacturer TEXT,
    first_seen   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    times_seen   INTEGER NOT NULL,
    PRIMARY KEY (network, key)
);
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    network   TEXT NOT NULL,
    ts        REAL NOT NULL,
    kind      TEXT NOT NULL,
    ip        TEXT NOT NULL,
    mac       TEXT,
    hostname  TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_network_ts ON events (network, ts);
"""


class DatabaseError(Exception):
    """Erro ao acessar o banco de dados de histórico."""


class HistoryDB:
    """Armazena dispositivos já vistos e eventos de presença por rede."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(path), check_same_thread=False, timeout=5)
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
        except (sqlite3.Error, OSError) as exc:
            raise DatabaseError(f"não foi possível abrir {path} ({exc})") from exc
        ensure_owner(path)

    def close(self) -> None:
        """Fecha a conexão."""
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def load_devices(self, network: str) -> list[Device]:
        """Dispositivos já vistos em ``network`` (todos com status OFFLINE)."""
        query = ("SELECT key, ip, mac, hostname, manufacturer, first_seen, last_seen, times_seen "
                 "FROM devices WHERE network = ?")
        try:
            with self._lock:
                rows = self._conn.execute(query, (network,)).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"erro ao ler o histórico ({exc})") from exc
        return [
            Device(key=r[0], ip=r[1], mac=r[2], hostname=r[3], manufacturer=r[4], first_seen=r[5],
                   last_seen=r[6], times_seen=r[7], status=Status.OFFLINE)
            for r in rows
        ]

    def save_devices(self, network: str, devices: Iterable[Device]) -> None:
        """Grava (insere ou atualiza) os dispositivos já confirmados ao menos uma vez."""
        rows = [
            (network, d.key, d.ip, d.mac, d.hostname, d.manufacturer, d.first_seen, d.last_seen, d.times_seen)
            for d in devices if d.times_seen > 0
        ]
        if not rows:
            return
        try:
            with self._lock, self._conn:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO devices "
                    "(network, key, ip, mac, hostname, manufacturer, first_seen, last_seen, times_seen) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        except sqlite3.Error as exc:
            raise DatabaseError(f"erro ao gravar dispositivos ({exc})") from exc

    def add_events(self, network: str, events: Iterable[DeviceEvent]) -> None:
        """Registra eventos e mantém apenas os mais recentes."""
        rows = [(network, e.timestamp, e.kind.value, e.ip, e.mac, e.hostname) for e in events]
        if not rows:
            return
        try:
            with self._lock, self._conn:
                self._conn.executemany(
                    "INSERT INTO events (network, ts, kind, ip, mac, hostname) VALUES (?, ?, ?, ?, ?, ?)", rows)
                self._conn.execute(
                    "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (_MAX_EVENTS,))
        except sqlite3.Error as exc:
            raise DatabaseError(f"erro ao gravar eventos ({exc})") from exc

    def recent_events(self, network: str, limit: int = 20) -> list[DeviceEvent]:
        """Eventos mais recentes da rede, do mais novo para o mais antigo."""
        try:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT ts, kind, ip, mac, hostname FROM events WHERE network = ? "
                    "ORDER BY id DESC LIMIT ?", (network, limit)).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"erro ao ler eventos ({exc})") from exc
        events = []
        for ts, kind, ip, mac, hostname in rows:
            try:
                event_kind = EventKind(kind)
            except ValueError:
                continue
            key: Optional[str] = mac or f"ip:{ip}"
            events.append(DeviceEvent(event_kind, ts, key or "", ip, mac, hostname))
        return events
