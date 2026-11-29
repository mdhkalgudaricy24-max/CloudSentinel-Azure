
"""
CloudSentinel Azure Function (Python v2 programming model).

Replaces the AWS Lambda `honeytoken-alert`. Called by the Azure Monitor alert
rule's Action Group webhook (Common Alert Schema enabled).
POST /api/honeytoken-alert
"""

import json
import logging

import azure.functions as func

import alerts
import detector
import responder

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


def handle(payload: dict) -> dict:
    results = []

    for event in detector.parse_alert(payload):
        event_type = detector.classify(event)

        if event_type is None:
            results.append({
                "object": event.object_key,
                "action": "ignored"
            })
            continue

        # Contain first, then notify through Telegram.
        if event_type == detector.EVENT_SAS_CREDENTIAL:
            try:
                response = responder.revoke_sas_policy()
            except Exception as exc:
                logging.exception("SAS revocation failed")
                response = (
                    f"REVOCATION FAILED: {exc} - revoke manually"
                )
        else:
            response = (
                "none (non-SAS access) - investigate the caller identity"
            )

        # Send Telegram notification after the response action.
        try:
            notified = alerts.send_alert(
                event,
                event_type,
                response
            )
        except Exception as exc:
            logging.exception("Telegram notification failed")
            notified = False
            response += (
                f" | Telegram notification failed: {exc}"
            )

        results.append(
            {
                "object": event.object_key,
                "type": event_type,
                "ip": event.caller_ip,
                "response": response,
                "notified": notified,
            }
        )

    return {
        "processed": len(results),
        "results": results
    }


@app.route(route="honeytoken-alert", methods=["POST"])
def honeytoken_alert(req: func.HttpRequest) -> func.HttpResponse:
    try:
        payload = req.get_json()
    except ValueError:
        return func.HttpResponse(
            "body must be JSON",
            status_code=400
        )

    try:
        summary = handle(payload)
    except detector.AlertPayloadError as exc:
        logging.warning("rejected payload: %s", exc)
        return func.HttpResponse(
            str(exc),
            status_code=400
        )

    logging.info("CloudSentinel: %s", summary)

    return func.HttpResponse(
        json.dumps(summary),
        mimetype="application/json",
        status_code=200
    )
