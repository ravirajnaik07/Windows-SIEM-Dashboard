def detect_threats(events):

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    threats = []

    # Count failed login events
    failed_login_count = sum(
        1 for event in events
        if isinstance(event, dict) and event.get("event_id") == 4625
    )

    # Detect repeated failed logins
    if failed_login_count >= 5:

        threats.append({
            "event_id": 4625,
            "source": "Windows Security",
            "severity": "HIGH",
            "alert": "Repeated failed Windows login activity detected",
            "message": f"{failed_login_count} failed login events detected."
        })

    for event in events:

        if not isinstance(event, dict):
            continue

        event_id = event.get("event_id")
        severity = event.get("severity", "LOW")

        # Skip individual failed login alerts when threshold is reached
        if event_id == 4625 and failed_login_count >= 5:
            continue

        # Individual failed login detection
        if event_id == 4625:

            threats.append({
                "event_id": event_id,
                "source": event.get("source"),
                "severity": "HIGH",
                "alert": "Failed Windows login attempt detected",
                "message": event.get("message")
            })

        elif severity == "HIGH":

            threats.append({
                "event_id": event_id,
                "source": event.get("source"),
                "severity": "HIGH",
                "alert": "High severity security event detected",
                "message": event.get("message")
            })

        elif severity == "MEDIUM":

            threats.append({
                "event_id": event_id,
                "source": event.get("source"),
                "severity": "MEDIUM",
                "alert": "Warning event detected",
                "message": event.get("message")
            })

    return threats