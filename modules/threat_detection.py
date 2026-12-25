def detect_threats(events):

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    threats = []

    for event in events:

        severity = event.get("severity", "LOW")

        if severity == "HIGH":

            threats.append({
                "event_id": event.get("event_id"),
                "source": event.get("source"),
                "severity": "HIGH",
                "alert": "High severity security event detected",
                "message": event.get("message")
            })

        elif severity == "MEDIUM":

            threats.append({
                "event_id": event.get("event_id"),
                "source": event.get("source"),
                "severity": "MEDIUM",
                "alert": "Warning event detected",
                "message": event.get("message")
            })

    return threats
