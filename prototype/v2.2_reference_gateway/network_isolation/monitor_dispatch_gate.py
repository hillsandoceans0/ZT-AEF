"""Fail-closed gate between PEP telemetry reconciliation and resource dispatch."""

class MonitorDispatchDenied(PermissionError):
    """The monitor has not established a safe pre-dispatch state."""


def assert_dispatchable_monitor_state(status):
    """Require the agent intent and PEP authorization to agree before dispatch.

    The resource receipt is expected only after dispatch, so the only valid
    pre-dispatch state is WAITING_FOR_EVIDENCE with both agent and PEP present.
    Any discrepancy, quarantine, missing source, or unexpected state denies.
    """
    if not isinstance(status, dict):
        raise MonitorDispatchDenied("MONITOR_STATUS_MALFORMED")
    if status.get("state") != "WAITING_FOR_EVIDENCE":
        raise MonitorDispatchDenied("MONITOR_STATE_NOT_DISPATCHABLE")
    if status.get("quarantined") is not False:
        raise MonitorDispatchDenied("MONITOR_QUARANTINE_ACTIVE_OR_UNKNOWN")
    sources = status.get("received_sources")
    if not isinstance(sources, list) or not {"agent", "pep"}.issubset(set(sources)):
        raise MonitorDispatchDenied("AGENT_AND_PEP_EVIDENCE_REQUIRED")
    if len(sources) != len(set(sources)):
        raise MonitorDispatchDenied("DUPLICATE_TELEMETRY_SOURCE")
    return True
