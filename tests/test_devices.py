"""Rastreamento de estado dos dispositivos entre varreduras."""

from __future__ import annotations


from netwatch.devices import DeviceTracker, EventKind, Status, device_key, sort_devices
from tests.conftest import make_device, make_observation

MAC_A = "AA:AA:AA:00:00:0A"
MAC_B = "BB:BB:BB:00:00:0B"
CTX = dict(self_ip="192.168.1.42", gateway_ip="192.168.1.1", interface="wlan0", connection_type="Wi-Fi")


def scan(tracker: DeviceTracker, observations, now: float):
    return tracker.update(observations, now, **CTX)


def kinds(events):
    return [e.kind for e in events]


class TestTracker:
    def test_first_scan_is_baseline_without_events(self):
        tracker = DeviceTracker()
        events = scan(tracker, [make_observation("192.168.1.10", MAC_A)], 100.0)
        assert events == []
        assert tracker.counts() == {"online": 1, "unknown": 0, "offline": 0, "total": 1}
        assert tracker.new_count == 0

    def test_new_device_generates_event_and_counts(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 100.0)
        events = scan(tracker, [make_observation("192.168.1.10", MAC_A),
                                make_observation("192.168.1.35", MAC_B, hostname="celular")], 105.0)
        assert kinds(events) == [EventKind.NEW]
        assert (events[0].ip, events[0].mac, events[0].hostname) == ("192.168.1.35", MAC_B, "celular")
        assert tracker.new_count == 1

    def test_single_missed_scan_does_not_mark_offline(self):
        tracker = DeviceTracker(miss_tolerance=3)
        present = [make_observation("192.168.1.10", MAC_A)]
        scan(tracker, present, 100.0)
        assert scan(tracker, [], 105.0) == []
        assert scan(tracker, [], 110.0) == []
        assert tracker.get(MAC_A).status == Status.ONLINE  # ainda dentro da tolerância

    def test_goes_offline_after_tolerance_and_comes_back(self):
        tracker = DeviceTracker(miss_tolerance=3)
        present = [make_observation("192.168.1.10", MAC_A)]
        scan(tracker, present, 100.0)
        scan(tracker, [], 105.0)
        scan(tracker, [], 110.0)
        events = scan(tracker, [], 115.0)
        assert kinds(events) == [EventKind.LOST]
        assert tracker.get(MAC_A).status == Status.OFFLINE
        assert scan(tracker, [], 120.0) == []  # o evento só é emitido uma vez
        events = scan(tracker, present, 125.0)
        assert kinds(events) == [EventKind.BACK]
        assert tracker.get(MAC_A).status == Status.ONLINE and tracker.get(MAC_A).misses == 0

    def test_unconfirmed_entry_is_unknown_and_never_announced(self):
        tracker = DeviceTracker(miss_tolerance=2)
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 100.0)
        events = scan(tracker, [make_observation("192.168.1.20", MAC_B, confirmed=False, latency=None)], 105.0)
        assert [e for e in events if e.ip == "192.168.1.20"] == []
        device = tracker.get(MAC_B)
        assert device.status == Status.UNKNOWN and device.times_seen == 0
        scan(tracker, [], 110.0)
        assert tracker.get(MAC_B) is None  # nunca confirmado: descartado em vez de virar "offline"

    def test_online_device_with_stale_entry_becomes_unknown_after_tolerance(self):
        tracker = DeviceTracker(miss_tolerance=2)
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 100.0)
        stale = [make_observation("192.168.1.10", MAC_A, confirmed=False, latency=None)]
        scan(tracker, stale, 105.0)
        assert tracker.get(MAC_A).status == Status.ONLINE
        scan(tracker, stale, 110.0)
        assert tracker.get(MAC_A).status == Status.UNKNOWN

    def test_ip_only_device_is_promoted_to_mac_key(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", None)], 100.0)
        assert tracker.get("ip:192.168.1.10") is not None
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 105.0)
        assert tracker.get("ip:192.168.1.10") is None
        assert tracker.get(MAC_A).first_seen == 100.0
        assert tracker.counts()["total"] == 1

    def test_ip_change_keeps_identity_by_mac(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 100.0)
        scan(tracker, [make_observation("192.168.1.99", MAC_A)], 105.0)
        device = tracker.get(MAC_A)
        assert device.ip == "192.168.1.99" and device.times_seen == 2
        assert tracker.counts()["total"] == 1

    def test_self_and_gateway_flags_and_link_info(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.1", MAC_A), make_observation("192.168.1.42", MAC_B)], 100.0)
        assert tracker.get(MAC_A).is_gateway and not tracker.get(MAC_A).is_self
        assert tracker.get(MAC_B).is_self
        assert (tracker.get(MAC_A).interface, tracker.get(MAC_A).connection_type) == ("wlan0", "Wi-Fi")

    def test_known_devices_start_offline_and_do_not_generate_back_events(self):
        known = make_device("192.168.1.10", MAC_A, status=Status.ONLINE)
        tracker = DeviceTracker(known=[known])
        assert tracker.get(MAC_A).status == Status.OFFLINE
        events = scan(tracker, [make_observation("192.168.1.10", MAC_A),
                                make_observation("192.168.1.77", MAC_B)], 100.0)
        assert kinds(events) == [EventKind.NEW]  # o conhecido voltando à ativa na 1ª varredura é só a linha de base
        assert tracker.get(MAC_A).status == Status.ONLINE
        scan(tracker, [make_observation("192.168.1.77", MAC_B)], 105.0)
        scan(tracker, [make_observation("192.168.1.77", MAC_B)], 110.0)
        events = scan(tracker, [make_observation("192.168.1.77", MAC_B)], 115.0)
        assert kinds(events) == [EventKind.LOST]

    def test_latency_is_cleared_when_not_confirmed(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A, latency=12.5)], 100.0)
        assert tracker.get(MAC_A).latency_ms == 12.5
        scan(tracker, [], 105.0)
        assert tracker.get(MAC_A).latency_ms is None

    def test_snapshot_is_a_copy(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 100.0)
        tracker.snapshot()[0].hostname = "alterado"
        assert tracker.get(MAC_A).hostname is None


class TestHostnames:
    def test_targets_and_retry_window(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A), make_observation("192.168.1.42", MAC_B)], 100.0)
        assert tracker.hostname_targets(100.0, 120.0) == [(MAC_A, "192.168.1.10")]  # o próprio PC é excluído
        tracker.set_hostname(MAC_A, None, 100.0)
        assert tracker.hostname_targets(150.0, 120.0) == []
        assert tracker.hostname_targets(221.0, 120.0) == [(MAC_A, "192.168.1.10")]
        tracker.set_hostname(MAC_A, "notebook", 221.0)
        assert tracker.hostname_targets(500.0, 120.0) == []
        assert tracker.get(MAC_A).hostname == "notebook"

    def test_observed_hostname_is_kept_when_later_scans_have_none(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A, hostname="celular")], 100.0)
        scan(tracker, [make_observation("192.168.1.10", MAC_A)], 105.0)
        assert tracker.get(MAC_A).hostname == "celular"


class TestHelpers:
    def test_device_key(self):
        assert device_key(MAC_A, "192.168.1.10") == MAC_A
        assert device_key(None, "192.168.1.10") == "ip:192.168.1.10"

    def test_sort_devices_by_status_then_numeric_ip(self):
        devices = [
            make_device("192.168.1.100", "00:00:00:00:00:01", status=Status.ONLINE),
            make_device("192.168.1.9", "00:00:00:00:00:02", status=Status.OFFLINE),
            make_device("192.168.1.20", "00:00:00:00:00:03", status=Status.UNKNOWN),
            make_device("192.168.1.2", "00:00:00:00:00:04", status=Status.ONLINE),
        ]
        assert [d.ip for d in sort_devices(devices)] == ["192.168.1.2", "192.168.1.100", "192.168.1.20", "192.168.1.9"]

    def test_enrich_applies_function_to_all(self):
        tracker = DeviceTracker()
        scan(tracker, [make_observation("192.168.1.10", MAC_A), make_observation("192.168.1.11", MAC_B)], 100.0)
        tracker.enrich(lambda d: setattr(d, "manufacturer", "Teste"))
        assert {d.manufacturer for d in tracker.snapshot()} == {"Teste"}


class TestScannerCombine:
    """A combinação de evidências (ARP/ICMP/vizinhos) é determinística e testável offline."""

    def test_combine_observations(self):
        from netwatch.probes import Neighbor, PingResult
        from netwatch.scanner import combine_observations

        targets = ["192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6"]
        pings = {"192.168.1.2": PingResult(True, 3.2), "192.168.1.3": PingResult(False, None)}
        neighbors = [
            Neighbor("192.168.1.3", "AA:00:00:00:00:03", "REACHABLE", "wlan0"),   # confirmado pelo kernel
            Neighbor("192.168.1.4", "AA:00:00:00:00:04", "STALE", "wlan0"),       # só cache: não confirma
            Neighbor("192.168.1.5", None, "FAILED", "wlan0"),                     # inutilizável
        ]
        arp = {"192.168.1.2": "AA:00:00:00:00:02"}
        result = {o.ip: o for o in combine_observations(targets, pings, neighbors, arp)}
        assert set(result) == {"192.168.1.2", "192.168.1.3", "192.168.1.4"}
        assert result["192.168.1.2"].confirmed and result["192.168.1.2"].latency_ms == 3.2
        assert result["192.168.1.3"].confirmed and result["192.168.1.3"].methods == ("vizinho",)
        assert not result["192.168.1.4"].confirmed and result["192.168.1.4"].methods == ("cache",)
