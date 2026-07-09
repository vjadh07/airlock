"""Tests for the structured investigation trace."""

from tracing import TraceCollector


def test_collector_records_events_in_order():
    c = TraceCollector()
    c.emit("agent_thought", text="looking at the registry")
    c.emit("tool_started", name="registry_metadata")

    assert [e.kind for e in c.events] == ["agent_thought", "tool_started"]
    assert c.events[1].data["name"] == "registry_metadata"
