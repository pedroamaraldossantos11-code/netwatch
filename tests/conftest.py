"""Fixtures compartilhadas: nenhum teste acessa a rede real."""

from __future__ import annotations

import ipaddress
import logging
import time
from typing import Optional

import pytest

from netwatch.devices import Device, Status
from netwatch.network import NetworkInfo
from netwatch.scanner import Observation


@pytest.fixture
def logger() -> logging.Logger:
    log = logging.getLogger("netwatch.tests")
    log.addHandler(logging.NullHandler())
    log.propagate = False
    return log


@pytest.fixture
def info() -> NetworkInfo:
    return NetworkInfo(
        interface="wlan0", ip="192.168.1.42", netmask="255.255.255.0",
        network=ipaddress.IPv4Network("192.168.1.0/24"), gateway="192.168.1.1",
        mac="AA:BB:CC:00:00:42", connection_type="Wi-Fi")


def make_observation(ip: str, mac: Optional[str] = None, confirmed: bool = True,
                     latency: Optional[float] = 5.0, hostname: Optional[str] = None) -> Observation:
    """Atalho para criar observações nos testes."""
    return Observation(ip, mac, confirmed, ("arp",) if confirmed else ("cache",), latency, hostname)


def make_device(ip: str = "192.168.1.10", mac: Optional[str] = "00:11:22:33:44:55", **kwargs) -> Device:
    """Atalho para criar dispositivos nos testes."""
    now = time.time()
    defaults = dict(key=mac or f"ip:{ip}", ip=ip, mac=mac, first_seen=now - 60, last_seen=now,
                    status=Status.ONLINE, times_seen=3)
    defaults.update(kwargs)
    return Device(**defaults)
