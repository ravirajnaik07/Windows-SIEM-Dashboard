from datetime import datetime, timezone


def create_security_alerts(threats):

    if not isinstance(threats, list):
        raise TypeError("Threats must be provided as a list.")

    security_alerts = []

    for index, threat in enumerate(threats, start=1):

        if not isinstance(threat, dict):
            raise TypeError("Each threat must be a dictionary.")

        alert = {
            "alert_id": f"ALERT-{index:03d}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_id": threat.get("event_id"),
            "source": threat.get("source", "Unknown"),
            "severity": threat.get("severity", "LOW"),
            "alert": threat.get("alert", "Security event detected"),
            "message": threat.get("message", ""),
            "status": "NEW"
        }

        security_alerts.append(alert)

    return security_alerts