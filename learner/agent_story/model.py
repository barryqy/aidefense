"""Connect the BarryBot exercise to the DevNet model."""

import http.client
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit


# DevNet allows about ten model requests a minute.
BUSY_WAITS = (10, 20, 30)
USED_UP = re.compile(rb"\b(\d+) of \1 requests used")


class ModelError(Exception):
    pass


def busy_wait(response, planned):
    """Use the wait the service asks for, up to one minute."""
    asked = response.getheader("Retry-After", "")
    return min(int(asked), 60) or planned if asked.isdecimal() else planned


class LabModel:
    def __init__(self):
        url = os.environ.get("LLM_BASE_URL", "").strip()
        self.key = os.environ.get("LLM_API_KEY", "").strip()
        self.name = os.environ.get("LLM_MODEL", "").strip() or "gpt-5-nano"
        if not url or not self.key:
            raise ModelError("Open this exercise in a DevNet lab terminal connected to the model.")
        try:
            self.endpoint = urlsplit(url)
            self.port = self.endpoint.port
        except ValueError as exc:
            raise ModelError("The lab model address is invalid.") from exc
        local_http = self.endpoint.scheme == "http" and self.endpoint.hostname in ("localhost", "127.0.0.1", "::1")
        if (not self.endpoint.hostname or (self.endpoint.scheme != "https" and not local_http)
                or self.endpoint.username is not None or self.endpoint.query or self.endpoint.fragment):
            raise ModelError("The lab model address is invalid.")

    def reply(self, messages, tools=None):
        payload = {"model": self.name, "messages": messages}
        if tools:
            payload["tools"] = tools
        limit = "max_completion_tokens" if self.name.startswith("gpt-5") else "max_tokens"
        payload[limit] = 1024
        for planned in (*BUSY_WAITS, None):
            status, body, wait = self.send(payload, planned)
            if status == 429 and (used := USED_UP.search(body)):
                raise ModelError(f"This lab session has used all {int(used[1])} of its model requests. "
                                 "Start the lab again when the session timer runs out.")
            if status != 429 or wait is None:
                break
            busy = f"The lab model is busy. Trying again in {wait} seconds..."
            # Learners get their own copy of this file, so it can't use the lab's color helper.
            color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
            print(f"\x1b[1;93m{busy}\x1b[0m" if color else busy, flush=True)
            time.sleep(wait)
        if status == 429:
            raise ModelError("The lab model is still busy. Wait a minute, then try again.")
        if status != 200:
            raise ModelError(f"The lab model returned HTTP {status}.")
        if len(body) > 131072:
            raise ModelError("The lab model reply was too large.")
        try:
            message = json.loads(body)["choices"][0]["message"]
            if not isinstance(message, dict):
                raise ValueError("Invalid message")
            return message
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ModelError("The lab model returned an unreadable reply.") from exc

    def send(self, payload, planned):
        connection_type = http.client.HTTPSConnection if self.endpoint.scheme == "https" else http.client.HTTPConnection
        connection = connection_type(self.endpoint.hostname, self.port, timeout=45)
        try:
            connection.request(
                "POST", self.endpoint.path.rstrip("/") + "/chat/completions",
                body=json.dumps(payload).encode("utf-8"),
                headers={"Authorization": "Bearer " + self.key, "Content-Type": "application/json"},
            )
            response = connection.getresponse()
            wait = busy_wait(response, planned) if planned is not None else None
            return response.status, response.read(131073), wait
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise ModelError("Could not reach the lab model.") from exc
        finally:
            connection.close()
