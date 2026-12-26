# SENTINEL SOC - Configuration Settings

APP_NAME = "SENTINEL SOC"

APP_VERSION = "1.0.0"

APP_DESCRIPTION = "Windows Security Intelligence Platform"

DEFAULT_LOG_SOURCE = "System"

DEFAULT_EVENT_LIMIT = 20

MAX_EVENT_LIMIT = 100

SUPPORTED_LOGS = [
    "System",
    "Application"
]

SEVERITY_LEVELS = {
    "HIGH": "Critical",
    "MEDIUM": "Warning",
    "LOW": "Informational"
}

STATUS_NEW = "NEW"
STATUS_REVIEWED = "REVIEWED"
STATUS_CLOSED = "CLOSED"