import subprocess
import json
from datetime import datetime, timezone

def collect_events(log_name="System", limit=5):

    allowed_logs = ["System", "Application", "Security"]

    if log_name not in allowed_logs:
        raise ValueError("Unsupported Windows Event Log.")

    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
        raise ValueError("Limit must be between 1 and 200.")

    powershell_script = f"""
    Get-WinEvent -LogName '{log_name}' -MaxEvents {limit} |
    Select-Object TimeCreated, Id, ProviderName,
    LevelDisplayName, MachineName, Message |
    ConvertTo-Json -Compress
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                powershell_script
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            error_message = result.stderr.strip()

            if "UnauthorizedAccessException" in error_message:
                raise PermissionError(
                    f"Access denied to the '{log_name}' event log. "
                    "Windows permissions are required."
                )

            raise RuntimeError(error_message)

        if not result.stdout.strip():
            return []

        events = json.loads(result.stdout)

        if isinstance(events, dict):
            events = [events]

        normalized_events = []

        for event in events:

            raw_timestamp = event.get("TimeCreated")

            timestamp = None

            if raw_timestamp and raw_timestamp.startswith("/Date("):
                milliseconds = int(raw_timestamp[6:-2])

                timestamp = datetime.fromtimestamp(
                    milliseconds / 1000,
                    tz=timezone.utc
                ).isoformat()

            normalized_events.append({
                "timestamp": timestamp,
                "event_id": event.get("Id"),
                "source": event.get("ProviderName"),
                "level": event.get("LevelDisplayName"),
                "computer": event.get("MachineName"),
                "message": event.get("Message")
            })

        return normalized_events

    except subprocess.TimeoutExpired:
        raise RuntimeError("Event collection timed out.")

    except json.JSONDecodeError:
        raise RuntimeError("Unable to parse event data.")
