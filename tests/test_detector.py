"""
Unit tests for CloudSentinel (no network, no Azurite needed).

  python -m pytest
"""

import copy
import json
from pathlib import Path
from unittest import mock

import pytest

import alerts
import detector
import function_app
import responder

SAMPLE = json.loads((Path(__file__).resolve().parent.parent / "samples" / "alert_sas_getblob.json").read_text())


def payload_with(**dims):
    p = copy.deepcopy(SAMPLE)
    d = p["data"]["alertContext"]["condition"]["allOf"][0]["dimensions"]
    for item in d:
        if item["name"] in dims:
            item["value"] = dims[item["name"]]
    return p


# ---------- detector: payload parsing ----------

def test_parses_sample_alert():
    [ev] = detector.parse_alert(SAMPLE)
    assert ev.caller_ip == "185.220.101.45"
    assert ev.operation == "GetBlob"
    assert ev.auth_type == "SAS"
    assert ev.account == "devstoreaccount1"
    assert ev.container == "honey-leaked-credentials"
    assert ev.blob == "credentials.json"
    assert ev.event_time == "2026-11-27T10:14:02.123Z"
    assert ev.alert_rule == "honeytoken-trigger"


def test_strips_quotes_from_objectkey_and_useragent():
    [ev] = detector.parse_alert(payload_with(
        ObjectKey='"/acct/honey-leaked-credentials/credentials.json"',
        UserAgentHeader='"curl/8.5.0"',
    ))
    assert ev.container == "honey-leaked-credentials"
    assert ev.user_agent == "curl/8.5.0"


@pytest.mark.parametrize("raw,expected", [
    ("185.220.101.45:51234", "185.220.101.45"),
    ("[2001:db8::1]:443", "2001:db8::1"),
    ("2001:db8::1", "2001:db8::1"),
    ("10.0.0.4", "10.0.0.4"),
    ("", "Unknown"),
])
def test_strip_port(raw, expected):
    assert detector.strip_port(raw) == expected


def test_missing_event_time_falls_back_to_fired_time():
    p = copy.deepcopy(SAMPLE)
    dims = p["data"]["alertContext"]["condition"]["allOf"][0]["dimensions"]
    p["data"]["alertContext"]["condition"]["allOf"][0]["dimensions"] = [
        d for d in dims if d["name"] != "EventTime"
    ]
    [ev] = detector.parse_alert(p)
    assert ev.event_time == "2026-11-27T10:15:30.000Z"


def test_multiple_conditions_give_multiple_events():
    p = copy.deepcopy(SAMPLE)
    allof = p["data"]["alertContext"]["condition"]["allOf"]
    allof.append(copy.deepcopy(allof[0]))
    assert len(detector.parse_alert(p)) == 2


def test_resolved_alert_is_ignored():
    p = copy.deepcopy(SAMPLE)
    p["data"]["essentials"]["monitorCondition"] = "Resolved"
    assert detector.parse_alert(p) == []


@pytest.mark.parametrize("bad", [
    [],
    {"schemaId": "something-else", "data": {}},
    {"schemaId": "azureMonitorCommonAlertSchema", "data": {"essentials": {}, "alertContext": {}}},
])
def test_rejects_bad_payloads(bad):
    with pytest.raises(detector.AlertPayloadError):
        detector.parse_alert(bad)


def test_rejects_alert_without_objectkey_dimension():
    p = copy.deepcopy(SAMPLE)
    p["data"]["alertContext"]["condition"]["allOf"][0]["dimensions"] = []
    with pytest.raises(detector.AlertPayloadError, match="ObjectKey"):
        detector.parse_alert(p)


# ---------- detector: classification ----------

def classify(**dims):
    [ev] = detector.parse_alert(payload_with(**dims))
    return detector.classify(ev)


def test_sas_on_decoy_is_credential_event():
    assert classify(AuthenticationType="SAS") == detector.EVENT_SAS_CREDENTIAL


@pytest.mark.parametrize("auth", ["AccountKey", "OAuth", "Anonymous"])
def test_non_sas_on_decoy_is_container_event(auth):
    assert classify(AuthenticationType=auth) == detector.EVENT_CONTAINER_ACCESS


def test_failed_sas_attempt_still_detected():
    # after revocation the attacker's retries are still logged as SAS requests
    assert classify(AuthenticationType="SAS", OperationName="GetBlob") == detector.EVENT_SAS_CREDENTIAL


def test_other_container_ignored():
    assert classify(ObjectKey="/acct/real-data/report.pdf") is None


def test_prefix_lookalike_container_ignored():
    assert classify(ObjectKey="/acct/honey-leaked-credentials-old/x") is None


def test_container_level_operation_detected():
    assert classify(ObjectKey="/acct/honey-leaked-credentials", OperationName="ListBlobs",
                    AuthenticationType="SAS") == detector.EVENT_SAS_CREDENTIAL


def test_own_revocation_operation_ignored():
    assert classify(OperationName="SetContainerACL", AuthenticationType="OAuth") is None


def test_container_name_configurable(monkeypatch):
    monkeypatch.setenv("HONEY_CONTAINER", "backup-svc-prod")
    assert classify(ObjectKey="/acct/backup-svc-prod/creds.json") == detector.EVENT_SAS_CREDENTIAL
    assert classify(ObjectKey="/acct/honey-leaked-credentials/credentials.json") is None


# ---------- alerts ----------

def test_geolocate_formats_city_country():
    fake = mock.MagicMock()
    fake.__enter__.return_value.read.return_value = b'{"status":"success","city":"Moscow","country":"Russia"}'
    with mock.patch("urllib.request.urlopen", return_value=fake):
        assert alerts.geolocate("185.220.101.45") == "Moscow, Russia"


def test_geolocate_never_raises():
    with mock.patch("urllib.request.urlopen", side_effect=OSError("rate limited")):
        assert alerts.geolocate("1.2.3.4") == "Unknown"


def test_geolocate_private_ip_unknown():
    fake = mock.MagicMock()
    fake.__enter__.return_value.read.return_value = b'{"status":"fail","message":"private range"}'
    with mock.patch("urllib.request.urlopen", return_value=fake):
        assert alerts.geolocate("127.0.0.1") == "Unknown"


def test_sas_message_matches_original_format():
    [ev] = detector.parse_alert(SAMPLE)
    subject, body = alerts.build_message(ev, detector.EVENT_SAS_CREDENTIAL, "Moscow, Russia", "revoked")
    assert "SAS HONEYTOKEN TRIGGERED" in subject
    for expected in ["Event: GetBlob", "Source IP: 185.220.101.45", "Location: Moscow, Russia",
                     "Container: honey-leaked-credentials", "Automated response: revoked"]:
        assert expected in body


def test_container_message():
    [ev] = detector.parse_alert(payload_with(AuthenticationType="AccountKey"))
    subject, body = alerts.build_message(ev, detector.EVENT_CONTAINER_ACCESS, "Unknown", "none")
    assert "BLOB HONEYTOKEN TRIGGERED" in subject
    assert "reconnaissance" in body


def test_send_email_skips_without_smtp(monkeypatch):
    monkeypatch.delenv("SMTP_HOST", raising=False)
    assert alerts.send_email("s", "b") is False


def test_send_email_uses_smtp(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_USER", "me@example.com")
    monkeypatch.setenv("SMTP_PASSWORD", "app-pass")
    monkeypatch.setenv("ALERT_TO", "me@example.com")
    with mock.patch("smtplib.SMTP") as smtp:
        assert alerts.send_email("subj", "body") is True
    conn = smtp.return_value.__enter__.return_value
    conn.starttls.assert_called_once()
    conn.login.assert_called_once_with("me@example.com", "app-pass")
    conn.send_message.assert_called_once()


# ---------- responder ----------

def fake_container(ids):
    c = mock.MagicMock()
    c.get_container_access_policy.return_value = {
        "public_access": None,
        "signed_identifiers": [mock.MagicMock(id=i, access_policy=f"policy-{i}") for i in ids],
    }
    return c


def test_revoke_removes_only_honeytoken_policy():
    c = fake_container(["honeytoken-backup-svc", "other-policy"])
    msg = responder.revoke_sas_policy(c)
    assert "revoked" in msg
    c.set_container_access_policy.assert_called_once_with(
        signed_identifiers={"other-policy": "policy-other-policy"}, public_access=None
    )


def test_revoke_is_idempotent():
    c = fake_container([])
    assert "already revoked" in responder.revoke_sas_policy(c)
    c.set_container_access_policy.assert_not_called()


# ---------- function pipeline ----------

def test_handle_sas_event_revokes_then_alerts():
    with mock.patch.object(responder, "revoke_sas_policy", return_value="revoked") as rev, \
         mock.patch.object(alerts, "send_alert", return_value=True) as send:
        out = function_app.handle(SAMPLE)
    rev.assert_called_once()
    send.assert_called_once()
    assert out["results"][0]["type"] == detector.EVENT_SAS_CREDENTIAL
    assert out["results"][0]["response"] == "revoked"


def test_handle_container_event_does_not_revoke():
    with mock.patch.object(responder, "revoke_sas_policy") as rev, \
         mock.patch.object(alerts, "send_alert", return_value=True):
        out = function_app.handle(payload_with(AuthenticationType="AccountKey"))
    rev.assert_not_called()
    assert out["results"][0]["type"] == detector.EVENT_CONTAINER_ACCESS


def test_handle_alerts_even_if_revocation_fails():
    with mock.patch.object(responder, "revoke_sas_policy", side_effect=RuntimeError("403")), \
         mock.patch.object(alerts, "send_alert", return_value=True) as send:
        out = function_app.handle(SAMPLE)
    send.assert_called_once()
    assert "REVOCATION FAILED" in out["results"][0]["response"]


def test_http_trigger_rejects_non_json():
    import azure.functions as func
    req = func.HttpRequest(method="POST", url="/api/honeytoken-alert", body=b"not json")
    resp = function_app.honeytoken_alert.build().get_user_function()(req)
    assert resp.status_code == 400


def test_http_trigger_rejects_wrong_schema():
    import azure.functions as func
    req = func.HttpRequest(method="POST", url="/api/honeytoken-alert",
                           body=json.dumps({"schemaId": "x"}).encode())
    resp = function_app.honeytoken_alert.build().get_user_function()(req)
    assert resp.status_code == 400
