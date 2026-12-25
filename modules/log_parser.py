from datetime import datetime


def parse_event(event):

    if not isinstance(event, dict):
        raise TypeError("Event must be a dictionary.")

    parsed_event = {
        "timestamp": event.get("timestamp"),
        "event_id": event.get("event_id"),
        "source": event.get("source", "Unknown"),
        "level": event.get("level", "Unknown"),
        "computer": event.get("computer", "Unknown"),
        "message": event.get("message", "")
    }

    # Normalize severity
    level = str(parsed_event["level"]).lower()

    if level in ["critical", "error"]:
        parsed_event["severity"] = "HIGH"

    elif level == "warning":
        parsed_event["severity"] = "MEDIUM"

    else:
        parsed_event["severity"] = "LOW"

    return parsed_event


def parse_events(events):

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    parsed_events = []

    for event in events:
        parsed_events.append(parse_event(event))

    return parsed_events