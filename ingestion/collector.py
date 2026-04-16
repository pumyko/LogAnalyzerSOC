#!/usr/bin/env python3

import json
import os
from datetime import datetime
from typing import Generator, Dict, Any

import paramiko


class LogCollector:
    """SSH-based real-time log ingestion collector."""

    def __init__(
        self,
        hostname: str = "siem-core-01",
        port: int = 2222,
        username: str = "soc_agent",
        password: str | None = None,
        key_filename: str | None = None,
    ) -> None:
        self.hostname = hostname
        self.port = port
        self.username = username
        self.password = password or os.getenv("SSH_PASSWORD")
        self.key_filename = key_filename
        self.client: paramiko.SSHClient | None = None

    def _connect(self) -> None:
        """Establish SSH connection."""
        if self.client:
            return

        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        if self.key_filename and os.path.exists(self.key_filename):
            self.client.connect(
                hostname=self.hostname,
                port=self.port,
                username=self.username,
                key_filename=self.key_filename,
                timeout=10,
            )
        else:
            self.client.connect(
                hostname=self.hostname,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=10,
                allow_agent=False,
                look_for_keys=False,
            )

    def stream_nginx_logs(self) -> Generator[Dict[str, Any], None, None]:
        """
        Streams nginx logs in real time.
        Each line becomes a raw ingestion event.
        """
        self._connect()

        command = "sudo tail -f /var/log/nginx/access.log"
        stdin, stdout, stderr = self.client.exec_command(command, get_pty=True)

        for line in iter(stdout.readline, ""):
            if not line.strip():
                continue

            raw_event = {
                "raw_log": line.strip(),
                "source": "nginx",
                "timestamp_ingested": datetime.utcnow().isoformat() + "Z",
                "host": self.hostname,
            }

            yield raw_event
            print(json.dumps(raw_event), flush=True)

    def close(self) -> None:
        """Close SSH connection."""
        if self.client:
            self.client.close()
            self.client = None


if __name__ == "__main__":
    collector = LogCollector(
        hostname="siem-core-01",
        port=2222,
        username="soc_agent",
    )

    try:
        print("Ingestion started. Waiting for nginx logs...")
        for event in collector.stream_nginx_logs():
            pass

    except KeyboardInterrupt:
        print("Ingestion stopped.")

    except Exception as e:
        print(f"Ingestion error: {e}")

    finally:
        collector.close()