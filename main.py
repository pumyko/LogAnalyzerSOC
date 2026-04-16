#!/usr/bin/env python3
import logging
import os

from ingestion.base_collector import make_collector
from pipeline.event_queue import EventQueue
from pipeline.pipeline_runner import PipelineRunner
from pipeline.scheduler import CycleScheduler
from storage.sqlite_store import SQLiteStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("siem.main")

COLLECTOR_SOURCE = os.getenv("COLLECTOR_SOURCE", "ssh")

COLLECTOR_CONFIG = {
    "hostname": os.getenv("SSH_HOST", "siem-core"),
    "port": int(os.getenv("SSH_PORT", "22")),
    "username": os.getenv("SSH_USER", "soc_agent"),
    "password": os.getenv("SSH_PASSWORD"),
    "key_filename": os.getenv("SSH_KEY"),
    "log_path": os.getenv("LOG_PATH", "/var/log/nginx/access.log"),
    "ingest_source": os.getenv("INGEST_SOURCE", "nginx"),
    "host": os.getenv("FLUENT_HOST", "0.0.0.0"),
    "path": os.getenv("FILE_PATH", ""),
}

RULES_PATH = os.getenv("RULES_PATH", "detections/rules.yaml")
DB_PATH = os.getenv("DB_PATH", "incidents/events.db")
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "200"))
BATCH_INTERVAL = float(os.getenv("BATCH_INTERVAL_SEC", "30"))


def main() -> None:
    store = SQLiteStore(DB_PATH)
    queue = EventQueue(maxlen=10_000)

    replayed = store.load_recent(limit=500)
    queue.extend(replayed)

    if replayed:
        logger.info("Replayed %d events", len(replayed))

    runner = PipelineRunner(store=store, queue=queue, rules_path=RULES_PATH)
    scheduler = CycleScheduler(
        batch_size=BATCH_SIZE,
        interval_sec=BATCH_INTERVAL,
    )

    collector = make_collector(COLLECTOR_SOURCE, COLLECTOR_CONFIG)

    logger.info(
        "Started | source=%s | rules=%s",
        COLLECTOR_SOURCE,
        RULES_PATH,
    )

    try:
        for raw_event in collector.stream():
            runner.ingest(raw_event)

            if scheduler.should_fire(len(queue)):
                runner.run_detection_cycle()
                scheduler.mark_fired()

    except KeyboardInterrupt:
        logger.info("Stopped")
    except Exception as exc:
        logger.error("Fatal error: %s", exc)
        raise
    finally:
        runner.close()
        store.close()
        collector.close()


if __name__ == "__main__":
    main()