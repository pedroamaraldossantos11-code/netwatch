"""Histórico em SQLite."""

from __future__ import annotations

import time

import pytest

from netwatch import database
from netwatch.database import DatabaseError, HistoryDB
from netwatch.devices import DeviceEvent, EventKind, Status
from tests.conftest import make_device

NET = "192.168.1.0/24"


@pytest.fixture
def db(tmp_path):
    history = HistoryDB(tmp_path / "sub" / "history.db")  # a pasta é criada automaticamente
    yield history
    history.close()


def test_save_and_load_roundtrip(db):
    device = make_device("192.168.1.15", "AA:BB:CC:DD:EE:FF", hostname="Galaxy-A15",
                         manufacturer="Samsung Electronics", first_seen=1000.0, last_seen=2000.0, times_seen=27)
    db.save_devices(NET, [device])
    (loaded,) = db.load_devices(NET)
    assert (loaded.ip, loaded.mac, loaded.hostname, loaded.manufacturer) == (
        "192.168.1.15", "AA:BB:CC:DD:EE:FF", "Galaxy-A15", "Samsung Electronics")
    assert (loaded.first_seen, loaded.last_seen, loaded.times_seen) == (1000.0, 2000.0, 27)
    assert loaded.status == Status.OFFLINE  # carregado do histórico: ainda não confirmado nesta sessão


def test_save_updates_existing_row(db):
    device = make_device(times_seen=1)
    db.save_devices(NET, [device])
    device.times_seen, device.hostname = 9, "novo-nome"
    db.save_devices(NET, [device])
    (loaded,) = db.load_devices(NET)
    assert loaded.times_seen == 9 and loaded.hostname == "novo-nome"


def test_never_confirmed_devices_are_not_stored(db):
    db.save_devices(NET, [make_device(times_seen=0)])
    assert db.load_devices(NET) == []


def test_networks_are_isolated(db):
    db.save_devices(NET, [make_device("192.168.1.10")])
    db.save_devices("10.0.0.0/24", [make_device("10.0.0.5", "00:11:22:33:44:99")])
    assert [d.ip for d in db.load_devices(NET)] == ["192.168.1.10"]
    assert [d.ip for d in db.load_devices("10.0.0.0/24")] == ["10.0.0.5"]


def test_events_are_returned_newest_first(db):
    now = time.time()
    db.add_events(NET, [DeviceEvent(EventKind.NEW, now + i, "k", f"192.168.1.{i}", None, None) for i in range(1, 6)])
    events = db.recent_events(NET, limit=3)
    assert [e.ip for e in events] == ["192.168.1.5", "192.168.1.4", "192.168.1.3"]
    assert all(e.kind is EventKind.NEW for e in events)


def test_event_roundtrip_fields(db):
    db.add_events(NET, [DeviceEvent(EventKind.LOST, 123.0, "AA:BB:CC:DD:EE:FF", "192.168.1.35",
                                    "AA:BB:CC:DD:EE:FF", "celular")])
    (event,) = db.recent_events(NET)
    assert (event.kind, event.ip, event.mac, event.hostname, event.timestamp) == (
        EventKind.LOST, "192.168.1.35", "AA:BB:CC:DD:EE:FF", "celular", 123.0)


def test_event_history_is_capped(db, monkeypatch):
    monkeypatch.setattr(database, "_MAX_EVENTS", 5)
    db.add_events(NET, [DeviceEvent(EventKind.NEW, float(i), "k", f"10.0.0.{i}", None, None) for i in range(20)])
    events = db.recent_events(NET, limit=100)
    assert len(events) == 5 and events[0].ip == "10.0.0.19"


def test_unknown_event_kind_rows_are_skipped(db):
    db._conn.execute("INSERT INTO events (network, ts, kind, ip) VALUES (?, 1, 'estranho', '1.1.1.1')", (NET,))
    db._conn.commit()
    assert db.recent_events(NET) == []


def test_data_persists_between_instances(tmp_path):
    path = tmp_path / "history.db"
    first = HistoryDB(path)
    first.save_devices(NET, [make_device("192.168.1.77")])
    first.close()
    second = HistoryDB(path)
    assert [d.ip for d in second.load_devices(NET)] == ["192.168.1.77"]
    second.close()


def test_unopenable_database_raises_clear_error(tmp_path):
    blocker = tmp_path / "arquivo"
    blocker.write_text("não é uma pasta")
    with pytest.raises(DatabaseError, match="não foi possível abrir"):
        HistoryDB(blocker / "history.db")


def test_corrupted_database_raises_clear_error(tmp_path):
    path = tmp_path / "history.db"
    path.write_bytes(b"isto nao e um banco sqlite" * 100)
    with pytest.raises(DatabaseError):
        HistoryDB(path)


def test_operations_after_close_raise_database_error(tmp_path):
    history = HistoryDB(tmp_path / "history.db")
    history.close()
    with pytest.raises(DatabaseError):
        history.load_devices(NET)
    with pytest.raises(DatabaseError):
        history.save_devices(NET, [make_device()])
    with pytest.raises(DatabaseError):
        history.add_events(NET, [DeviceEvent(EventKind.NEW, 1.0, "k", "1.1.1.1", None, None)])
    with pytest.raises(DatabaseError):
        history.recent_events(NET)
