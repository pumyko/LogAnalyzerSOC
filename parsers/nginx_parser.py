#!/usr/bin/env python3

import re
from datetime import datetime, timezone


class NginxParser:
    _LOG_PATTERN = re.compile(
        r'^(?P<ip>[\d.:]+) - - \[(?P<time_local>[^\]]+)\] '
        r'"(?P<request>[^"]+)" (?P<status>\d+) \d+ '
        r'"[^"]*" "(?P<user_agent>[^"]*)"$'
    )

    @staticmethod
    def parse(raw_line: str) -> dict:
        match = NginxParser._LOG_PATTERN.match(raw_line.strip())
        if not match:
            raise ValueError(f"Invalid nginx log format: {raw_line[:80]!r}")

        data = match.groupdict()

        dt = datetime.strptime(data["time_local"], "%d/%b/%Y:%H:%M:%S %z")
        utc_dt = dt.astimezone(timezone.utc)
        timestamp = utc_dt.isoformat().replace("+00:00", "Z")

        request_parts = data["request"].split()
        method = request_parts[0] if request_parts else "UNKNOWN"
        uri = request_parts[1] if len(request_parts) > 1 else "/"

        status_code = int(data["status"])

        return {
            "timestamp": timestamp,
            "source": {"ip": data["ip"]},
            "http": {
                "request": {"method": method, "uri": uri},
                "response": {"status_code": status_code},
            },
            "user_agent": {"original": data["user_agent"]},
            "event": {"category": "web", "action": "access"},
            "_source": "nginx",
        }