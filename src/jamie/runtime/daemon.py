"""Asyncio event-driven service daemon dispatching Blackboard events to registered subscribers."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventRecord, EventType, StrictModel

EventHandler = Callable[[EventRecord], Awaitable[None] | None]


class DaemonStats(StrictModel):
    last_seq: int = 0
    events_dispatched: int = 0
    handler_errors: int = 0


class EventDrivenDaemon:
    """Cursor-based asyncio daemon that wakes subscribed agents on new Blackboard events."""

    def __init__(
        self,
        blackboard: Blackboard,
        *,
        mission_id: str,
        poll_interval_s: float = 0.25,
    ) -> None:
        self._bb = blackboard
        self._mission_id = mission_id
        self._poll_interval_s = poll_interval_s
        self._subscribers: dict[EventType, list[EventHandler]] = {}
        self._last_seq: int = 0
        self._events_dispatched: int = 0
        self._handler_errors: int = 0
        self._stop_event = asyncio.Event()

    @property
    def stats(self) -> DaemonStats:
        return DaemonStats(
            last_seq=self._last_seq,
            events_dispatched=self._events_dispatched,
            handler_errors=self._handler_errors,
        )

    def subscribe(self, event_type: EventType, handler: EventHandler) -> None:
        self._subscribers.setdefault(event_type, []).append(handler)

    def stop(self) -> None:
        self._stop_event.set()

    async def step_once(self) -> int:
        """Process all new events strictly after `last_seq`. Returns count of newly processed events."""
        events = self._bb.list_events(mission_id=self._mission_id)
        new_events = [ev for ev in events if ev.seq > self._last_seq]
        for ev in new_events:
            for handler in self._subscribers.get(ev.event_type, []):
                try:
                    res = handler(ev)
                    if asyncio.iscoroutine(res):
                        await res
                    self._events_dispatched += 1
                except Exception:
                    self._handler_errors += 1
            self._last_seq = ev.seq
        return len(new_events)

    async def run(self, *, max_cycles: int | None = None) -> DaemonStats:
        """Run the event dispatch loop until `stop()` is called or `max_cycles` is reached."""
        cycles = 0
        while not self._stop_event.is_set():
            await self.step_once()
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval_s)
            except TimeoutError:
                continue
        return self.stats
