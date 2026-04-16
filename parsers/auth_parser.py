#!/usr/bin/env python3

import re
from datetime import datetime


class AuthParser:
    """Auth.log (sshd) parser."""

    _FAILED_PATTERN = re.compile(
        r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:]+)'
    )
    _ACCEPTED_PATTERN = re.compile(
        r'Accepted password for (?P<user>\S+) from (?P<ip>[\d.:]+)'
    )
    _INVALID_PATTERN = re.compile(
        r'Invalid user (?P<user>\S+) from (?P<ip>[\d.:]+)'
    )

    @staticmethod
    def parse(raw_line: str) -> dict:
        """
        Parse raw auth.log line into structured event.
        Raises ValueError on invalid format (no partial data allowed).
        """
        line = raw_line.strip()

        if "Failed password" in line:
            match = AuthParser._FAILED_PATTERN.search(line)
            action = "login_failed"
            status_code = 401
        elif "Accepted password" in line:
            match = AuthParser._ACCEPTED_PATTERN.search(line)
            action = "login_success"
            status_code = 200
        elif "Invalid user" in line:
            match = AuthParser._INVALID_PATTERN.search(line)
            action = "invalid_user"
            status_code = 403
        else:
            raise ValueError("Invalid auth.log format")

        if not match:
            raise ValueError("Invalid auth.log format")

        data = match.groupdict()

        # Timestamp: if absent in raw line → current UTC
        timestamp = datetime.utcnow().isoformat() + "Z"

        return {
            "timestamp": timestamp,
            "source": {
                "ip": data["ip"]
            },
            "http": {
                "request": {
                    "method": "AUTH",
                    "uri": "ssh/login"
                },
                "response": {
                    "status_code": status_code
                }
            },
            "user_agent": {
                "original": "sshd"
            },
            "event": {
                "category": "auth",
                "action": action
            }
        }