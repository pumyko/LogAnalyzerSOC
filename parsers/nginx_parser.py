import re
from datetime import datetime, timezone


class NginxParser:
    _LOG_PATTERN = re.compile(
        r'^(?P<ip>[\d.:]+) - - \[(?P<time_local>[^\]]+)\] '
        r'"(?P<request>[^"]+)" (?P<status>\d+) \d+ '
        r'"[^"]*" "(?P<user_agent>[^"]*)"$'
    )

    @staticmethod
    def parse(raw_line: str, host: str = "unknown") -> dict:
        match = NginxParser._LOG_PATTERN.match(raw_line.strip())
        if not match:
            raise ValueError(f"Invalid nginx log: {raw_line[:80]!r}")

        data = match.groupdict()

        dt = datetime.strptime(data["time_local"], "%d/%b/%Y:%H:%M:%S %z")
        timestamp = dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

        parts = data["request"].split()
        method = parts[0] if parts else "UNKNOWN"
        uri = parts[1] if len(parts) > 1 else "/"

        return {
            "timestamp": timestamp,
            "source": {"ip": data["ip"]},
            "http": {
                "request": {
                    "method": method,
                    "uri": uri,
                },
                "response": {
                    "status_code": int(data["status"]),
                },
            },
            "user_agent": {
                "original": data["user_agent"],
            },
            "event": {
                "category": "web",
                "action": "access",
            },
            "_source": "nginx",
            "meta": {
                "raw_log": raw_line.strip(),
                "ingest_source": "nginx",
                "host": host,
            },
        }