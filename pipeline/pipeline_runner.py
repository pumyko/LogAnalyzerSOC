import logging
from pathlib import Path

from parsers.nginx_parser import NginxParser
from parsers.auth_parser import AuthParser
from parsers.normalizer import Normalizer
from enricher.enricher import Enricher
from correlation.window_aggregator import WindowAggregator
from correlation.attack_correlator import AttackCorrelator
from detections.rule_engine import RuleEngine
from alerts.suppressor import AlertSuppressor
from alerts.telegram_alert import TelegramAlert
from reports.incident_builder import IncidentBuilder
from storage.sqlite_store import SQLiteStore
from pipeline.event_queue import EventQueue

logger = logging.getLogger("siem.pipeline")

INCIDENT_DIR = Path("incidents")
INCIDENT_DIR.mkdir(parents=True, exist_ok=True)


class PipelineRunner:
    def __init__(
        self,
        store: SQLiteStore,
        queue: EventQueue,
        rules_path: str = "detections/rules.yaml",
    ) -> None:
        self._store = store
        self._queue = queue

        self._nginx_parser = NginxParser()
        self._auth_parser = AuthParser()
        self._normalizer = Normalizer()
        self._enricher = Enricher()

        self._aggregator = WindowAggregator(window_minutes=5, step_minutes=1)
        self._correlator = AttackCorrelator()
        self._engine = RuleEngine(rules_path=rules_path)

        self._suppressor = AlertSuppressor(window_seconds=300)
        self._alert = TelegramAlert()
        self._incident = IncidentBuilder()

    def ingest(self, raw_event: dict) -> None:
        event = self._process_raw(raw_event)
        if not event:
            return
        self._queue.push(event)
        self._store.save_event(event)

    def run_detection_cycle(self) -> None:
        batch = self._queue.peek()
        if not batch:
            return

        windows = self._aggregator.aggregate(batch)
        alerts_raw = self._engine.run(windows)

        chains = self._correlator.correlate(batch)
        alerts = self._suppressor.filter(alerts_raw)

        if not alerts and not chains:
            return

        logger.info(
            "Cycle completed: alerts=%d chains=%d",
            len(alerts),
            len(chains),
        )

        self._alert.send_bulk(alerts)

        incident = self._incident.build_incident(alerts, batch, chains)
        path = INCIDENT_DIR / f"{incident['incident_id']}.json"
        self._incident.save_to_file(incident, str(path))

        logger.info("Incident saved: %s", path)

    def close(self) -> None:
        self._enricher.close()

    def _process_raw(self, raw_event: dict) -> dict | None:
        raw_log = raw_event.get("raw_log", "")
        source = raw_event.get("meta", {}).get("ingest_source", "nginx")

        try:
            if source == "nginx":
                parsed = self._nginx_parser.parse(raw_log)
            elif source in {"auth", "auth.log"}:
                parsed = self._auth_parser.parse(raw_log)
            else:
                logger.debug("Unsupported source: %s", source)
                return None
        except ValueError:
            return None

        normalized = self._normalizer.normalize(parsed)
        if not normalized:
            return None

        return self._enricher.enrich(normalized)