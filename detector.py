"""
Detection logic for CloudSentinel (Azure port of aws-honeytoken-detection).

AWS original: CloudWatch Logs subscription filter matched CloudTrail events
containing "honeytoken-backup-svc" or "honey-leaked-credentials", and the
Lambda's process_event() pulled who/what/where out of each event.

Azure: a scheduled log search alert rule queries StorageBlobLogs and calls this
Function through an Action Group webhook using the Common Alert Schema. The
StorageBlobLogs fields arrive as alert *dimensions* (the alert rule must split
by the columns listed in DIMENSION_FIELDS).

Detection condition (verified against the StorageBlobLogs schema):
  * request touched the decoy container  -> ObjectKey starts with
    /<account>/<HONEY_CONTAINER>
  * AuthenticationType == "SAS"            -> the leaked decoy SAS credential
                                             was used  (AWS: IAM honeytoken)
  * any other AuthenticationType           -> someone with real access is
                                             poking the decoy container
                                             (AWS: S3 honey bucket)
StorageBlobLogs has no documented column carrying the SAS signed identifier
(stored access policy ID), so the policy ID is NOT used for detection.
"""

import os
from dataclasses import dataclass, field

COMMON_ALERT_SCHEMA_ID = "azureMonitorCommonAlertSchema"

# StorageBlobLogs columns the alert rule must use as dimensions (max 6).
DIMENSION_FIELDS = (
    "CallerIpAddress",
    "OperationName",
    "AuthenticationType",
    "ObjectKey",
    "UserAgentHeader",
    "EventTime",  # KQL: extend EventTime = tostring(TimeGenerated)
)

# Our own response action (revoking the stored access policy) touches the
# decoy container too; don't alert on it.
DEFAULT_IGNORED_OPERATIONS = "GetContainerACL,SetContainerACL"

EVENT_SAS_CREDENTIAL = "SAS_CREDENTIAL"   # was IAM HONEYTOKEN
EVENT_CONTAINER_ACCESS = "CONTAINER_ACCESS"  # was S3 HONEYTOKEN


class AlertPayloadError(ValueError):
    """Payload is not a usable Azure Monitor Common Alert Schema log alert."""


@dataclass
class StorageEvent:
    caller_ip: str = "Unknown"
    operation: str = "Unknown"
    auth_type: str = "Unknown"
    object_key: str = ""
    user_agent: str = "Unknown"
    event_time: str = "Unknown"
    account: str = ""
    container: str = ""
    blob: str = ""
    alert_rule: str = ""
    raw_dimensions: dict = field(default_factory=dict)


def honey_container() -> str:
    return os.environ.get("HONEY_CONTAINER", "honey-leaked-credentials")


def ignored_operations() -> set:
    raw = os.environ.get("IGNORED_OPERATIONS", DEFAULT_IGNORED_OPERATIONS)
    return {op.strip().lower() for op in raw.split(",") if op.strip()}


def _strip_quotes(value) -> str:
    if value is None:
        return ""
    value = str(value).strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value


def strip_port(address: str) -> str:
    """CallerIpAddress includes the port: '1.2.3.4:5678' or '[2001:db8::1]:443'."""
    address = _strip_quotes(address)
    if not address:
        return "Unknown"
    if address.startswith("["):
        return address[1:address.index("]")] if "]" in address else address
    if address.count(":") == 1:
        return address.split(":")[0]
    return address  # bare IPv6 without port, or already clean


def split_object_key(object_key: str):
    """ObjectKey looks like '/account/container/path/to/blob'."""
    parts = _strip_quotes(object_key).lstrip("/").split("/", 2)
    account = parts[0] if len(parts) > 0 else ""
    container = parts[1] if len(parts) > 1 else ""
    blob = parts[2] if len(parts) > 2 else ""
    return account, container, blob


def parse_alert(payload: dict) -> list:
    """Turn a Common Alert Schema log-alert payload into StorageEvents.

    Returns [] for 'Resolved' notifications (nothing to act on).
    """
    if not isinstance(payload, dict):
        raise AlertPayloadError("payload must be a JSON object")
    if payload.get("schemaId") != COMMON_ALERT_SCHEMA_ID:
        raise AlertPayloadError(
            "not a Common Alert Schema payload - enable the common alert "
            "schema on the Action Group webhook"
        )

    data = payload.get("data") or {}
    essentials = data.get("essentials") or {}
    if essentials.get("monitorCondition") == "Resolved":
        return []

    conditions = ((data.get("alertContext") or {}).get("condition") or {}).get("allOf") or []
    if not conditions:
        raise AlertPayloadError("alertContext.condition.allOf is empty")

    events = []
    for cond in conditions:
        dims = {
            d.get("name"): d.get("value")
            for d in (cond.get("dimensions") or [])
            if d.get("name")
        }
        if not dims.get("ObjectKey"):
            raise AlertPayloadError(
                "alert has no ObjectKey dimension - the alert rule must split "
                "by: " + ", ".join(DIMENSION_FIELDS)
            )
        account, container, blob = split_object_key(dims.get("ObjectKey"))
        events.append(
            StorageEvent(
                caller_ip=strip_port(dims.get("CallerIpAddress", "")),
                operation=_strip_quotes(dims.get("OperationName")) or "Unknown",
                auth_type=_strip_quotes(dims.get("AuthenticationType")) or "Unknown",
                object_key=_strip_quotes(dims.get("ObjectKey")),
                user_agent=_strip_quotes(dims.get("UserAgentHeader")) or "Unknown",
                event_time=_strip_quotes(dims.get("EventTime"))
                or essentials.get("firedDateTime", "Unknown"),
                account=account,
                container=container,
                blob=blob,
                alert_rule=essentials.get("alertRule", ""),
                raw_dimensions=dims,
            )
        )
    return events


def classify(event: StorageEvent):
    """Return EVENT_SAS_CREDENTIAL, EVENT_CONTAINER_ACCESS, or None (ignore)."""
    if event.container != honey_container():
        return None
    if event.operation.lower() in ignored_operations():
        return None
    if event.auth_type.upper() == "SAS":
        return EVENT_SAS_CREDENTIAL
    return EVENT_CONTAINER_ACCESS
