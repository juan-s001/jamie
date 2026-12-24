"""Stdlib UDP DNS canary listener (`socketserver.UDPServer`) for OOB DNS verification."""

from __future__ import annotations

import socketserver
import struct
import threading


class DnsCanaryState:
    """Thread-safe recorder of observed DNS query names."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queries: dict[str, int] = {}

    def record(self, qname: str) -> None:
        key = qname.rstrip(".").lower()
        with self._lock:
            self._queries[key] = self._queries.get(key, 0) + 1

    def has_token(self, token: str) -> bool:
        needle = token.lower()
        with self._lock:
            return any(needle in q for q in self._queries)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._queries)


def parse_dns_qname(packet: bytes) -> str:
    """Parse the first QNAME from a standard RFC 1035 DNS query packet."""
    if len(packet) < 13:
        return ""
    offset = 12
    labels: list[str] = []
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            break
        if length > 63 or offset + 1 + length > len(packet):
            break
        labels.append(packet[offset + 1 : offset + 1 + length].decode("ascii", errors="replace"))
        offset += 1 + length
    return ".".join(labels)


def build_dns_query_packet(qname: str, *, txid: int = 0x1234) -> bytes:
    """Build a minimal RFC 1035 A-record DNS query packet for testing."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qbytes = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".") if p) + b"\x00"
    question = qbytes + struct.pack("!HH", 1, 1)
    return header + question


def make_dns_canary_server(host: str = "127.0.0.1", port: int = 0) -> tuple[socketserver.UDPServer, DnsCanaryState]:
    """Create a stdlib UDPServer recording queried DNS names and replying with NXDOMAIN."""
    state = DnsCanaryState()

    class _Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data, sock = self.request
            if len(data) < 12:
                return
            qname = parse_dns_qname(data)
            if qname:
                state.record(qname)
            txid = data[:2]
            # Standard response, QR=1, RCODE=3 (NXDOMAIN), preserving question section
            resp = txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + data[12:]
            sock.sendto(resp, self.client_address)

    server = socketserver.UDPServer((host, port), _Handler)
    return server, state
