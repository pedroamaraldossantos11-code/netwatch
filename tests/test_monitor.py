"""Monitor: varredura, enriquecimento, histórico e tolerância a erros (rede simulada)."""

from __future__ import annotations

import threading

import pytest

from netwatch import monitor as monitor_module
from netwatch.config import Config
from netwatch.devices import EventKind, Status
from netwatch.monitor import Monitor
from netwatch.network import NetworkError
from netwatch.scanner import ScanResult
from tests.conftest import make_observation

MAC_ROUTER = "AC:DE:48:00:00:01"
MAC_PHONE = "DA:A1:19:00:00:02"  # MAC aleatório (privado)


class FakeNetwork:
    """Controla o que o scanner "vê" e o que a rede informa, sem tocar na rede real."""

    def __init__(self, info):
        self.info = info
        self.observations = [make_observation("192.168.1.1", MAC_ROUTER)]
        self.names = {"192.168.1.1": "router"}
        self.fail: Exception | None = None
        self.resolved: list[str] = []

    def detect(self, preferred=None):
        if self.fail:
            raise self.fail
        return self.info

    def scan(self, info):
        return ScanResult(list(self.observations), 0.1, "ARP direto + ICMP", None, ["nota de teste"])

    def resolver_factory(self, fake):
        class Resolver:
            def __init__(self, timeout, gateway=None, nameservers=None):
                pass

            def resolve(self, ip):
                fake.resolved.append(ip)
                return fake.names.get(ip)

        return Resolver


@pytest.fixture
def net(info, monkeypatch):
    fake = FakeNetwork(info)
    monkeypatch.setattr(monitor_module, "detect_network", fake.detect)
    monkeypatch.setattr(monitor_module.Scanner, "scan", fake.scan)
    monkeypatch.setattr(monitor_module, "HostnameResolver", fake.resolver_factory(fake))
    monkeypatch.setattr(monitor_module.socket, "gethostname", lambda: "meu-notebook.local")
    return fake


@pytest.fixture
def oui_file(tmp_path):
    path = tmp_path / "oui.tsv"
    path.write_text("ACDE48\tTP-Link Technologies\nDAA119\tNão deve ser usado\n", encoding="utf-8")
    return path


def make_monitor(tmp_path, logger, oui_file, **config_kwargs):
    config = Config(**config_kwargs)
    return Monitor(config, logger, tmp_path / "history.db", oui_path=oui_file)


def test_scan_lists_self_gateway_vendor_and_hostnames(net, tmp_path, logger, oui_file):
    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    report = monitor.scan_once()
    assert report is not None and monitor.error is None and report.found == 2
    by_ip = {d.ip: d for d in monitor.devices()}
    router, me = by_ip["192.168.1.1"], by_ip["192.168.1.42"]
    assert router.hostname == "router" and router.manufacturer == "TP-Link Technologies" and router.is_gateway
    assert me.is_self and me.hostname == "meu-notebook" and me.mac == "AA:BB:CC:00:00:42"
    assert "192.168.1.42" not in net.resolved  # o nome do próprio PC não é consultado na rede
    assert monitor.notes[-1] == "nota de teste" and monitor.counts()["online"] == 2


def test_random_mac_gets_no_vendor_and_is_flagged(net, tmp_path, logger, oui_file):
    net.observations.append(make_observation("192.168.1.30", MAC_PHONE))
    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    monitor.scan_once()
    phone = next(d for d in monitor.devices() if d.ip == "192.168.1.30")
    assert phone.manufacturer is None and phone.mac_randomized and phone.hostname is None


def test_new_and_lost_devices_produce_events_with_hostname(net, tmp_path, logger, oui_file):
    monitor = make_monitor(tmp_path, logger, oui_file, miss_tolerance=2)
    monitor.connect()
    monitor.scan_once()
    net.names["192.168.1.35"] = "celular"
    net.observations.append(make_observation("192.168.1.35", MAC_PHONE))
    report = monitor.scan_once()
    assert [(e.kind, e.ip, e.hostname) for e in report.events] == [(EventKind.NEW, "192.168.1.35", "celular")]
    assert monitor.new_count == 1
    net.observations.pop()
    monitor.scan_once()
    report = monitor.scan_once()
    assert [(e.kind, e.ip) for e in report.events] == [(EventKind.LOST, "192.168.1.35")]
    assert monitor.counts()["offline"] == 1
    assert [e.kind for e in monitor.session_events()] == [EventKind.LOST, EventKind.NEW]  # mais recente primeiro


def test_history_persists_across_runs_without_false_events(net, tmp_path, logger, oui_file):
    first = make_monitor(tmp_path, logger, oui_file)
    first.connect()
    first.scan_once()
    first.close()

    second = make_monitor(tmp_path, logger, oui_file)
    second.connect()
    assert {d.ip: d.status for d in second.devices()}["192.168.1.1"] == Status.OFFLINE  # conhecido, ainda não visto
    report = second.scan_once()
    assert report.events == []  # reencontrar dispositivos conhecidos não é "novo" nem "voltou"
    router = next(d for d in second.devices() if d.ip == "192.168.1.1")
    assert router.times_seen == 2 and router.status == Status.ONLINE and router.hostname == "router"
    second.close()


def test_history_can_be_disabled(net, tmp_path, logger, oui_file):
    monitor = make_monitor(tmp_path, logger, oui_file, history_enabled=False)
    monitor.connect()
    monitor.scan_once()
    assert not (tmp_path / "history.db").exists() and monitor.history_events() == []


def test_hostname_and_oui_can_be_disabled(net, tmp_path, logger, oui_file):
    monitor = make_monitor(tmp_path, logger, oui_file, hostname_resolution=False, oui_enabled=False)
    monitor.connect()
    monitor.scan_once()
    router = next(d for d in monitor.devices() if d.is_gateway)
    assert router.hostname is None and router.manufacturer is None and net.resolved == []


def test_missing_oui_database_degrades_gracefully(net, tmp_path, logger):
    monitor = Monitor(Config(), logger, tmp_path / "h.db", oui_path=tmp_path / "nao-existe.tsv")
    monitor.connect()
    assert monitor.scan_once() is not None
    assert any("OUI" in note for note in monitor.notes)
    assert next(d for d in monitor.devices() if d.is_gateway).manufacturer is None


def test_unavailable_history_database_is_reported_not_fatal(net, tmp_path, logger, oui_file):
    blocker = tmp_path / "arquivo"
    blocker.write_text("x")
    monitor = Monitor(Config(), logger, blocker / "h.db", oui_path=oui_file)
    monitor.connect()
    assert monitor.scan_once() is not None
    assert any("Histórico desativado" in note for note in monitor.notes)


def test_network_failure_sets_error_and_recovers(net, tmp_path, logger, oui_file):
    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    monitor.scan_once()
    net.fail = NetworkError("Wi-Fi desconectado")
    assert monitor.scan_once() is None and monitor.error == "Wi-Fi desconectado"
    assert len(monitor.devices()) == 2  # a última lista continua disponível
    net.fail = None
    assert monitor.scan_once() is not None and monitor.error is None


def test_connect_raises_network_error(net, tmp_path, logger, oui_file):
    net.fail = NetworkError("sem rede")
    with pytest.raises(NetworkError):
        make_monitor(tmp_path, logger, oui_file).connect()


def test_unexpected_error_is_captured(net, tmp_path, logger, oui_file, monkeypatch):
    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    monkeypatch.setattr(monitor_module.Scanner, "scan", lambda *a: (_ for _ in ()).throw(RuntimeError("quebrou")))
    assert monitor.scan_once() is None and "quebrou" in monitor.error
    assert not monitor.scanning  # o lock é sempre liberado


def test_network_change_resets_tracked_devices(net, tmp_path, logger, oui_file, info):
    import dataclasses
    import ipaddress

    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    monitor.scan_once()
    net.info = dataclasses.replace(info, ip="10.0.0.5", netmask="255.255.255.0", gateway="10.0.0.1",
                                   network=ipaddress.IPv4Network("10.0.0.0/24"))
    net.observations = [make_observation("10.0.0.1", MAC_ROUTER)]
    monitor.scan_once()
    assert monitor.info.cidr == "10.0.0.0/24"
    assert {d.ip for d in monitor.devices()} == {"10.0.0.1", "10.0.0.5"}


def test_no_gateway_adds_note(net, tmp_path, logger, oui_file, info):
    import dataclasses

    net.info = dataclasses.replace(info, gateway=None)
    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    assert any("sem gateway" in note for note in monitor.notes)


def test_concurrent_scan_is_rejected(net, tmp_path, logger, oui_file, monkeypatch):
    monitor = make_monitor(tmp_path, logger, oui_file)
    monitor.connect()
    started, release = threading.Event(), threading.Event()

    def slow_scan(scanner, info):
        started.set()
        release.wait(5)
        return ScanResult([], 0.0, "teste", None, [])

    monkeypatch.setattr(monitor_module.Scanner, "scan", slow_scan)
    worker = threading.Thread(target=monitor.scan_once)
    worker.start()
    assert started.wait(5) and monitor.scanning
    assert monitor.scan_once() is None  # segunda varredura simultânea é recusada
    release.set()
    worker.join(5)
    assert not monitor.scanning


def test_log_does_not_contain_hostnames_or_full_macs(net, tmp_path, oui_file, caplog):
    import logging

    logger = logging.getLogger("netwatch")
    logger.propagate = True
    net.names["192.168.1.35"] = "celular-da-maria"
    monitor = Monitor(Config(), logger, tmp_path / "h.db", oui_path=oui_file)
    monitor.connect()
    with caplog.at_level(logging.INFO, logger="netwatch"):
        monitor.scan_once()
        net.observations.append(make_observation("192.168.1.35", MAC_PHONE))
        monitor.scan_once()
    logger.propagate = False
    text = caplog.text
    assert "Novo dispositivo detectado: 192.168.1.35" in text
    assert "celular-da-maria" not in text and MAC_PHONE not in text and "DA:A1:19:**:**:**" in text
