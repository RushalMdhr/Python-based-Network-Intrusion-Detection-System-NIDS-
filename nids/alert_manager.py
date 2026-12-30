"""Alert logging and persistence coordinator."""

import logging

from nids.database import NidsDatabase
from nids.models import SecurityAlert


class AlertManager:
    def __init__(self, database: NidsDatabase) -> None:
        self.database = database
        self.logger = logging.getLogger("nids.alerts")

    def publish(self, alert: SecurityAlert) -> int:
        """Persist and log an alert, returning its database record ID."""
        record_id = self.database.save_alert(alert)
        self.logger.warning(
            "[%s] %s at %s (%s -> %s): %s; detected_ports=%s; evidence=%s",
            alert.severity.upper(),
            alert.rule,
            alert.timestamp,
            alert.source_ip,
            alert.destination_ip,
            alert.message,
            alert.detected_ports,
            alert.details,
        )
        return record_id
