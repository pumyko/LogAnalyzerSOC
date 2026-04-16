import logging
import os
from datetime import datetime, timezone
from typing import Iterator

import paramiko

from ingestion.base_collector import BaseCollector

logger = logging.getLogger(__name__)


class SSHCollector(BaseCollector):
    def __init__(
        self,
        hostname: str,
        port: int = 22,
        username: str = "soc_agent",
        password: str | None = None,
        key_filename: str | None = None,
        log_path: str = "/var/log/nginx/access.log",
        ingest_source: str = "nginx",
    ) -> None:
        self._hostname = hostname
        self._port = port
        self._username = username
        self._password = password or os.getenv("SSH_PASSWORD")
        self._key_filename = key_filename
        self._log_path = log_path
        self._ingest_source = ingest_source
        self._client: paramiko.SSHClient | None = None

    def _connect(self) -> None:
        if self._client:
            return

        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        kwargs = dict(
            hostname=self._hostname,
            port=self._port,
            username=self._username,
            timeout=10,
        )

        if self._key_filename and os.path.exists(self._key_filename):
            kwargs["key_filename"] = self._key_filename
        else:
            kwargs.update(
                password=self._password,
                allow_agent=False,
                look_for_keys=False,
            )

        self._client.connect(**kwargs)
        logger.info("Connected SSH %s:%s", self._hostname, self._port)

    def stream(self) -> Iterator[dict]:
        self._connect()

        _, stdout, _ = self._client.exec_command(
            f"sudo tail -f {self._log_path}", get_pty=True
        )

        for line in iter(stdout.readline, ""):
            line = line.strip()
            if not line:
                continue

            yield {
                "raw_log": line,
                "meta": {
                    "raw_log": line,
                    "ingest_source": self._ingest_source,
                    "host": self._hostname,
                    "timestamp_ingested": datetime.now(timezone.utc)
                    .isoformat()
                    .replace("+00:00", "Z"),
                },
            }

    def close(self) -> None:
        if self._client:
            self._client.close()
            self._client = None
            logger.info("SSH disconnected")