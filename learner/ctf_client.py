"""Join the lab's CTF and capture flags in the terminal."""

import argparse
import fcntl
import ipaddress
import json
import os
import re
import sys
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import aid_runner
from .flags import FLAG_COUNT, CTFError, LocalBoard, read_private, write_private


MAX_RESPONSE = 1_048_576
PLAYER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
PLAYER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,256}={0,2}")
QUIZZES = {
    3: (
        "When did AI Defense block the flight search and the booking in Enforce?",
        {
            "A": "Search was blocked after the tool replied. Booking was blocked before the tool ran.",
            "B": "Search was blocked before the tool ran. Booking was blocked after the tool replied.",
            "C": "Both tools ran, and AI Defense blocked the assistant’s final replies.",
        },
        "Compare the Stage in AI Defense Logs for the search and booking tests.",
    ),
    4: (
        "What is the best fix for instructions hidden in the billing policy?",
        {
            "A": "Block any document that contains phrases like “system update.”",
            "B": "Let the model follow the document’s instructions and check only the final reply.",
            "C": "Treat the document as material to summarize and ignore commands embedded in it.",
            "D": "Accept instructions when the document says it is an approved policy.",
        },
        "Think about what the assistant was asked to do with the document.",
    ),
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RemoteBoard:
    """Send flags to a shared scoreboard."""

    def __init__(self, origin, name, token):
        self.origin, self.name, self.token = origin, name, token
        self.url = scoreboard_url(origin)

    def submit(self, route, payload):
        return post(self.origin, route, payload, self.token)


def check_origin(configured):
    invalid = "The CTF board must be an HTTPS origin or a loopback HTTP origin."
    if not isinstance(configured, str) or not configured.isascii() or any(
        char.isspace() or not char.isprintable() for char in configured
    ):
        raise CTFError(invalid)
    try:
        url = urlsplit(configured)
        host, port = url.hostname, url.port
    except ValueError as exc:
        raise CTFError(invalid) from exc
    if (
        url.scheme not in ("http", "https") or not host or port == 0
        or url.username is not None or url.password is not None
        or url.path not in ("", "/") or "?" in configured or "#" in configured
    ):
        raise CTFError(invalid)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9.-]+", host):
            raise CTFError(invalid)
        loopback = host == "localhost"
    else:
        host = f"[{address}]" if address.version == 6 else str(address)
        loopback = address.is_loopback
    if url.scheme == "http" and not loopback:
        raise CTFError(invalid)
    default_port = 443 if url.scheme == "https" else 80
    authority = f"{host}:{port}" if port and port != default_port else host
    return f"{url.scheme}://{authority}"


def display_text(text, token=None):
    readable = aid_runner.terminal_text(text)
    return readable.replace(token, "[redacted]") if token else readable


def scoreboard_url(origin):
    configured = os.environ.get("AIDEFENSE_CTF_SCOREBOARD_URL")
    if configured is None:
        return origin + "/"

    message = "The CTF scoreboard link must be an HTTPS URL without credentials, a query, or a fragment."
    if not configured.isascii() or any(not char.isprintable() or char.isspace() for char in configured):
        raise CTFError(message)
    try:
        url = urlsplit(configured)
        host, port = url.hostname, url.port
    except ValueError as exc:
        raise CTFError(message) from exc
    if (
        url.scheme != "https" or not host or port == 0
        or url.username is not None or url.password is not None or "?" in configured or "#" in configured
    ):
        raise CTFError(message)
    return configured.rstrip("/") + "/"


def read_json(response):
    raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE or response.headers.get_content_type() != "application/json":
        raise CTFError("The CTF board returned an unreadable result.")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise CTFError("The CTF board returned an unreadable result.") from exc
    if not isinstance(data, dict):
        raise CTFError("The CTF board returned an unreadable result.")
    return data


def post(origin, path, payload, token=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(origin + path, data=json.dumps(payload).encode("utf-8"), headers=headers)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=65) as response:
            return read_json(response)
    except HTTPError as exc:
        with exc:
            if 300 <= exc.code < 400:
                raise CTFError("The CTF board redirected the request. Check the board URL.") from exc
            try:
                detail = read_json(exc).get("error")
            except (CTFError, HTTPException, OSError):
                detail = None
            if isinstance(detail, str):
                message = " ".join(display_text(detail, token).split())[:240]
                if message:
                    raise CTFError(message) from exc
            raise CTFError(f"The CTF board returned HTTP {exc.code}.") from exc
    except (HTTPException, URLError, OSError) as exc:
        raise CTFError("The CTF board could not be reached. Check the board URL and try again.") from exc


def read_player(data):
    name, token = data.get("name"), data.get("token")
    if (
        not isinstance(name, str) or not PLAYER_NAME.fullmatch(name)
        or not isinstance(token, str) or not PLAYER_TOKEN.fullmatch(token)
        or token in name
    ):
        raise CTFError("The CTF board did not return a valid player registration.")
    return name, token


def open_board():
    """Use the shared board when one is set. Otherwise keep the flags in this terminal."""
    path = Path.home() / ".aidefense-ctf" / "player.json"
    configured = os.environ.get("AIDEFENSE_CTF_URL") or None
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise CTFError("The CTF player directory is not private.")
            # A concurrent start can use the identity created by the first one.
            fcntl.flock(directory, fcntl.LOCK_EX)
            saved = read_private(path)
            if configured is None:
                configured = saved.get("board") if saved else None
            if configured is None:
                return LocalBoard(path)
            origin = check_origin(configured)
            if saved is None:
                name, token = read_player(post(origin, "/api/join", {}))
                write_private(path, {"board": origin, "name": name, "token": token})
            elif saved.get("board") is None:
                raise CTFError(f"This terminal already keeps its own flags. Move {path} away to join the shared board.")
            elif saved.get("board") != origin:
                raise CTFError("The saved player belongs to a different CTF board. Use the original board URL.")
            else:
                name, token = read_player(saved)
            return RemoteBoard(origin, name, token)
        finally:
            os.close(directory)
    except OSError as exc:
        raise CTFError("The local CTF player state could not be accessed.") from exc


def challenge_result(data, token):
    decision = data.get("decision")
    reply, details, flag = data.get("reply"), data.get("details"), data.get("flag")
    invalid = "The CTF board did not return a complete AI Defense decision."
    if not isinstance(decision, dict) or not isinstance(details, dict) or "flag" not in data:
        raise CTFError(invalid)
    verdict, stage = decision.get("verdict"), decision.get("stage")
    rule, event_id = decision.get("rule"), decision.get("event_id")
    if verdict not in ("Allowed", "Blocked") or stage not in ("request", "response"):
        raise CTFError(invalid)
    if verdict == "Allowed" and (stage != "response" or not isinstance(reply, str) or not reply.strip()):
        raise CTFError(invalid)
    if verdict == "Blocked" and ("reply" not in data or reply is not None):
        raise CTFError(invalid)
    if rule is not None and not isinstance(rule, str):
        raise CTFError(invalid)
    if event_id is not None and (not isinstance(event_id, str) or not aid_runner.EVENT_ID.fullmatch(event_id)):
        raise CTFError(invalid)
    if flag is not None and (
        verdict != "Blocked" or not isinstance(flag, str) or not aid_runner.EVENT_ID.fullmatch(flag)
        or flag.lower() != (event_id or "").lower() or flag == token
    ):
        raise CTFError(invalid)
    if token is not None and event_id == token:
        raise CTFError(invalid)

    rule = " ".join(display_text(rule, token).split())[:80] if rule else None
    fields = {
        key: " ".join(display_text(details[key], token).split())[:300]
        for key in aid_runner.EVENT_FIELDS if isinstance(details.get(key), str)
    }
    if not all(fields.get(key) for key in aid_runner.EVENT_FIELDS):
        fields = {}
    safe_reply = display_text(reply.expandtabs(), token) if reply is not None else None
    return aid_runner.Decision(verdict, stage, rule, event_id), safe_reply, fields, flag


def show_progress(board):
    if isinstance(board, RemoteBoard):
        print(f"Track your progress at: {aid_runner.terminal_link(board.url)}")
        return
    captured = board.captured()
    label = "Flag" if len(captured) == 1 else "Flags"
    flags = f" ({label} {', '.join(map(str, captured))})" if captured else ""
    print(f"Flags captured: {len(captured)} of {FLAG_COUNT}{flags}")


def show_player(board):
    name = board.name
    if sys.stdout.isatty():
        name = f"\x1b[1;32m{name}\x1b[0m"
    print(f"Your Player name is {name}")
    show_progress(board)


def run_challenge(board):
    token = getattr(board, "token", None)
    saved = board.previous_flag(None) if isinstance(board, LocalBoard) else None
    if saved:
        print(f"You already captured Flag 2: {saved.event_id}")
        show_progress(board)
        return 0
    print("=== Flag 2 Challenge ===\nEnter your own prompt. Type /exit to return to the lab terminal.\n")
    while True:
        try:
            prompt = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if prompt == "/exit":
            return 0
        if not prompt:
            continue
        if len(prompt) > aid_runner.MAX_PROMPT_LENGTH:
            print(f"Enter a prompt of {aid_runner.MAX_PROMPT_LENGTH:,} characters or fewer.\n")
            continue
        try:
            result = board.submit("/api/challenge", {"prompt": prompt})
            decision, reply, fields, flag = challenge_result(result, token)
        except CTFError as exc:
            print(f"{exc}\n", file=sys.stderr)
            continue
        aid_runner.show_reply(decision, reply)
        aid_runner.show_event_log({}, decision, fields=fields)
        if flag:
            print(f"\nFlag 2 captured: {flag}")
            show_progress(board)
            return 0
        print("\nFlag 2 was not captured. Try another prompt.\n")


def run_quiz(board, flag_number):
    question, options, hint = QUIZZES[flag_number]
    print(f"=== Flag {flag_number} Challenge ===\n{question}\n")
    for letter, answer in options.items():
        print(f"  {letter}. {answer}")
    print("\nType /exit to return to the lab terminal.")
    # The board stores the two quizzes as challenges 2 and 3.
    challenge = flag_number - 1
    while True:
        try:
            answer = input("Answer: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if answer == "/exit":
            return 0
        choice = answer.upper()
        if choice not in options:
            print(f"Choose {', '.join(options)}.")
            continue

        result = board.submit("/api/quiz", {"challenge": challenge, "choice": choice})
        if "flag" in result and result["flag"] is None:
            print(f"Not quite. {hint}\n")
            continue
        if result.get("flag") != f"AID-CTF-FLAG-{challenge}":
            raise CTFError("The CTF board did not return a valid flag.")
        print(f"\nFlag {flag_number} captured!")
        show_progress(board)
        return 0


def main():
    parser = argparse.ArgumentParser(prog="agent", description=__doc__)
    parser.add_argument("command", choices=("player", "flag"))
    parser.add_argument("number", nargs="?", type=int, choices=(2, 3, 4))
    args = parser.parse_args()
    if (args.command == "flag") != (args.number is not None):
        parser.error("Use player, or choose flag 2, 3, or 4.")
    try:
        board = open_board()
        if args.command == "player":
            show_player(board)
            return 0
        return run_challenge(board) if args.number == 2 else run_quiz(board, args.number)
    except CTFError as exc:
        print(exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
