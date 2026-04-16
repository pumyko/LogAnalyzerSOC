import json
import logging
import socket
from datetime import datetime, timezone
from typing import Iterator

from ingestion.base_collector import BaseCollector

logger = logging.getLogger(__name__)

BUFFER_SIZE = 65536


class FluentBitCollector(BaseCollector):
    def __init__(self, host: str = "0.0.0.0", port: int = 24224) -> None:
        self._host = host
        self._port = port
        self._server: socket.socket | None = None

    def _start_server(self) -> None:
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self._host, self._port))
        self._server.listen(5)
        logger.info("FluentBitCollector listening on %s:%s", self._host, self._port)

    def stream(self) -> Iterator[dict]:
        self._start_server()

        while True:
            try:
                conn, addr = self._server.accept()
                logger.info("FluentBit connection from %s", addr)
                yield from self._read_connection(conn, addr[0])
            except Exception as exc:
                logger.warning("FluentBitCollector accept error: %s", exc)

    def _read_connection(self, conn: socket.socket, remote_host: str) -> Iterator[dict]:
        buf = ""

        try:
            while True:
                data = conn.recv(BUFFER_SIZE)
                if not data:
                    break

                buf += data.decode("utf-8", errors="replace")

                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue

                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        logger.debug("Bad JSON: %s", line[:80])
                        continue

                    tag = record.get("tag", "")
                    ingest_source = "auth" if "auth" in tag else "nginx"

                    raw_log = record.get("log") or record.get("message") or json.dumps(record)

                    yield {
                        "raw_log": raw_log,
                        "meta": {
                            "raw_log": raw_log,
                            "ingest_source": ingest_source,
                            "host": remote_host,
                            "fluent_bit_tag": tag,
                            "timestamp_ingested": datetime.now(timezone.utc)
                            .isoformat()
                            .replace("+00:00", "Z"),
                        },
                    }
        finally:
            conn.close()

    def close(self) -> None:
        if self._server:
            self._server.close()
            self._server = None