from abc import ABC, abstractmethod
from typing import Iterator


class BaseCollector(ABC):
    def stream(self) -> Iterator[dict]:
        yield from ()

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def make_collector(source: str, config: dict) -> "BaseCollector":
    if source == "ssh":
        from ingestion.ssh_collector import SSHCollector
        return SSHCollector(
            hostname=config.get("hostname", "siem-core"),
            port=config.get("port", 22),
            username=config.get("username", "soc_agent"),
            password=config.get("password"),
            key_filename=config.get("key_filename"),
            log_path=config.get("log_path", "/var/log/nginx/access.log"),
            ingest_source=config.get("ingest_source", "nginx"),
        )

    if source == "fluent_bit":
        from ingestion.fluent_bit_collector import FluentBitCollector
        return FluentBitCollector(
            host=config.get("host", "localhost"),
            port=config.get("port", 24224),
        )

    if source == "file":
        from ingestion.file_collector import FileCollector
        return FileCollector(
            path=config.get("path", ""),
            ingest_source=config.get("ingest_source", "nginx"),
        )

    raise ValueError(f"Unknown collector source: {source!r}")