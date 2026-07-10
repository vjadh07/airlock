"""Tests for the structured investigation trace."""

from tracing import TraceCollector


def test_collector_records_events_in_order():
    c = TraceCollector()
    c.emit("agent_thought", text="looking at the registry")
    c.emit("tool_started", name="registry_metadata")

    assert [e.kind for e in c.events] == ["agent_thought", "tool_started"]
    assert c.events[1].data["name"] == "registry_metadata"


def test_on_emit_callback_fires_live_for_each_event():
    # The SSE stream needs events as they happen, not just at the end. on_emit is
    # called with each TraceEvent the moment it is emitted, while .events still
    # accumulates as before.
    seen = []
    c = TraceCollector(on_emit=seen.append)
    c.emit("tool_started", name="fetch_tarball")
    c.emit("verdict", decision="BLOCK")

    assert [e.kind for e in seen] == ["tool_started", "verdict"]
    assert seen[0].data["name"] == "fetch_tarball"
    assert [e.kind for e in c.events] == ["tool_started", "verdict"]
