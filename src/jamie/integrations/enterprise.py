"""Vendor-neutral SIEM, EDR, and Ticketing adapter protocols and reference implementations."""

from __future__ import annotations

import uuid
from typing import Protocol

from jamie.core.schemas import StrictModel


class SiemAlert(StrictModel):
    alert_id: str
    source: str
    severity: str
    summary: str


class TicketRecord(StrictModel):
    ticket_id: str
    title: str
    finding_id: str
    status: str = "OPEN"


class SiemAdapter(Protocol):
    def emit_alert(self, alert: SiemAlert) -> str: ...


class EdrAdapter(Protocol):
    def apply_containment(self, *, host_id: str, action: str) -> str: ...
    def revert_containment(self, *, containment_id: str) -> bool: ...


class TicketingAdapter(Protocol):
    def create_ticket(self, *, title: str, finding_id: str) -> TicketRecord: ...


class InMemorySiemAdapter:
    """Reference vendor-neutral SIEM adapter for local testing and dry-runs."""

    def __init__(self) -> None:
        self.alerts: list[SiemAlert] = []

    def emit_alert(self, alert: SiemAlert) -> str:
        self.alerts.append(alert)
        return alert.alert_id


class InMemoryEdrAdapter:
    """Reference vendor-neutral EDR containment adapter for local testing and dry-runs."""

    def __init__(self) -> None:
        self.active: dict[str, tuple[str, str]] = {}

    def apply_containment(self, *, host_id: str, action: str) -> str:
        cid = f"edr-{uuid.uuid4().hex[:8]}"
        self.active[cid] = (host_id, action)
        return cid

    def revert_containment(self, *, containment_id: str) -> bool:
        return self.active.pop(containment_id, None) is not None


class InMemoryTicketingAdapter:
    """Reference vendor-neutral ticketing adapter (Jira/Linear/GitHub Issues boundary)."""

    def __init__(self) -> None:
        self.tickets: dict[str, TicketRecord] = {}

    def create_ticket(self, *, title: str, finding_id: str) -> TicketRecord:
        tid = f"TKT-{len(self.tickets) + 1:04d}"
        rec = TicketRecord(ticket_id=tid, title=title, finding_id=finding_id)
        self.tickets[tid] = rec
        return rec
