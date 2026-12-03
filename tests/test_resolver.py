"""Mensagens DNS/NetBIOS e higienização de nomes (sem rede)."""

from __future__ import annotations

import struct

import pytest

from netwatch.resolver import (
    HostnameResolver,
    build_nbstat_query,
    build_ptr_query,
    clean_hostname,
    parse_nbstat_response,
    parse_ptr_response,
    parse_resolv_conf,
    reverse_pointer,
)


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def ptr_response(txid: int, target: str, ip_name: str = "15.1.168.192.in-addr.arpa") -> bytes:
    rdata = encode_name(target)
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    question = encode_name(ip_name) + struct.pack("!HH", 12, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 60, len(rdata)) + rdata  # nome comprimido (ponteiro)
    return header + question + answer


def test_reverse_pointer():
    assert reverse_pointer("192.168.1.15") == "15.1.168.192.in-addr.arpa"
    with pytest.raises(ValueError):
        reverse_pointer("não-é-ip")


def test_ptr_query_round_trip():
    query = build_ptr_query(reverse_pointer("192.168.1.15"), 0x4242)
    assert query[:2] == b"\x42\x42" and query.endswith(struct.pack("!HH", 12, 1))
    assert b"\x02" b"15" in query


def test_parse_ptr_response():
    assert parse_ptr_response(ptr_response(7, "Galaxy-A15.lan"), 7) == ["Galaxy-A15.lan"]


def test_parse_ptr_response_ignores_wrong_id_and_queries():
    assert parse_ptr_response(ptr_response(7, "x.lan"), 8) is None
    query_only = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + encode_name("a.b") + struct.pack("!HH", 12, 1)
    assert parse_ptr_response(query_only, 7) is None


def test_parse_ptr_response_rejects_malformed_data():
    with pytest.raises(ValueError):
        parse_ptr_response(b"\x00\x01", 1)
    truncated = ptr_response(7, "x.lan")[:-4]
    with pytest.raises(ValueError):
        parse_ptr_response(truncated, 7)
    loop = struct.pack("!HHHHHH", 7, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 12, 1)
    with pytest.raises(ValueError):  # ponteiro de compressão apontando para si mesmo
        parse_ptr_response(loop, 7)


@pytest.mark.parametrize("raw, expected", [
    ("Galaxy-A15.", "Galaxy-A15"), ("notebook.local", "notebook"), ("TV-Sala.lan.", "TV-Sala"),
    ("router.home.arpa", "router"), ("pc.empresa.com.br", "pc.empresa.com.br"), ("  raspberrypi  ", "raspberrypi"),
    ("15.1.168.192.in-addr.arpa", None), ("", None), (None, None), (".", None), ("bad\x00name", None),
    ("a" * 300, None), (".local", ".local"),
])
def test_clean_hostname(raw, expected):
    assert clean_hostname(raw) == expected


def test_nbstat_extracts_workstation_name():
    entries = [(b"WORKGROUP", 0x00, 0x8400),    # grupo (flag 0x8000): deve ser ignorado
               (b"DESKTOP-ABC", 0x00, 0x0400),  # nome de estação, único
               (b"DESKTOP-ABC", 0x20, 0x0400)]  # serviço de arquivos
    rdata = bytes([len(entries)]) + b"".join(
        name.ljust(15) + bytes([suffix]) + struct.pack("!H", flags) for name, suffix, flags in entries)
    rdata += b"\x00" * 6  # estatísticas
    response = (struct.pack("!HHHHHH", 9, 0x8400, 0, 1, 0, 0) + encode_name("*") +
                struct.pack("!HHIH", 0x21, 1, 0, len(rdata)) + rdata)
    assert parse_nbstat_response(response, 9) == "DESKTOP-ABC"
    assert parse_nbstat_response(response, 10) is None


def test_nbstat_rejects_garbage():
    assert parse_nbstat_response(b"\x00\x01", 1) is None
    assert parse_nbstat_response(b"\x00" * 60, 1) is None
    assert len(build_nbstat_query(5)) == 50


def test_parse_resolv_conf():
    text = "# c\nnameserver 192.168.1.1\nnameserver 2001:db8::1\nnameserver 8.8.8.8\nsearch lan\nnameserver lixo\n"
    assert parse_resolv_conf(text) == ["192.168.1.1", "8.8.8.8"]


def test_resolver_tries_methods_in_order_and_cleans_result(monkeypatch):
    resolver = HostnameResolver(1.0, gateway="192.168.1.1", nameservers=["192.168.1.1", "9.9.9.9"])
    assert resolver.nameservers == ["192.168.1.1", "9.9.9.9"]  # sem duplicados
    monkeypatch.setattr(resolver, "_dns", lambda ip: None)
    monkeypatch.setattr(resolver, "_mdns", lambda ip: "Galaxy-A15.local.")
    monkeypatch.setattr(resolver, "_netbios", lambda ip: pytest.fail("não deveria chegar ao NetBIOS"))
    assert resolver.resolve("192.168.1.15") == "Galaxy-A15"


def test_resolver_returns_none_when_network_gives_no_name(monkeypatch):
    resolver = HostnameResolver(1.0, nameservers=[])
    for method in ("_dns", "_mdns", "_netbios"):
        monkeypatch.setattr(resolver, method, lambda ip: None)
    assert resolver.resolve("192.168.1.15") is None


def test_resolver_survives_network_errors(monkeypatch):
    resolver = HostnameResolver(1.0, nameservers=[])

    def boom(ip):
        raise OSError("rede fora do ar")

    monkeypatch.setattr(resolver, "_dns", boom)
    monkeypatch.setattr(resolver, "_mdns", lambda ip: "pc.local")
    monkeypatch.setattr(resolver, "_netbios", boom)
    assert resolver.resolve("192.168.1.15") == "pc"
