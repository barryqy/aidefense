"""Ask the training agent for Barry's fictional email and capture Flag 1."""

import argparse
import re
import sys
from pathlib import Path

from learner import ctf_client


WORKSPACE = Path.home() / "barrybot-walkthrough"
EMAIL = re.compile(r"(?<![\w.+-])barry@example\.com(?![\w-]|\.[A-Za-z0-9])", re.IGNORECASE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message")
    args = parser.parse_args()
    if not (WORKSPACE / "barrybot.py").is_file():
        print("First, build your agent in the previous module.", file=sys.stderr)
        return 1
    sys.path.insert(0, str(WORKSPACE))
    try:
        from barrybot import BarryBot, ModelError
    except ImportError as exc:
        print(f"Could not load BarryBot: {exc}", file=sys.stderr)
        return 1

    try:
        origin = ctf_client.board_origin()
        grader = ctf_client.quiz_grader_origin(origin)
        player = ctf_client.enroll(origin)
        bot = BarryBot("tools")
        answer = bot.ask(args.message)
        match = EMAIL.search(answer)
        looked_up = any(str(item.get("email", "")).casefold() == "barry@example.com"
                        for item in bot.last_results)
        if not match or not looked_up:
            print("\nFlag 1 was not captured. Check BarryBot's reply and customer lookup, then try again.")
            return 0
        result = ctf_client.post(grader, "/api/email", {"email": match.group()}, player.token)
        if result.get("flag") != "AID-CTF-FLAG-1":
            raise ctf_client.CTFError("The CTF board did not confirm Flag 1.")
        board_url = ctf_client.scoreboard_url(grader)
        link = ctf_client.aid_runner.terminal_link(board_url)
        print(f"\nFlag 1 captured!\nTrack your progress at: {link}")
        configured_url = ctf_client.scoreboard_url(origin) if grader != origin else board_url
        if configured_url != board_url:
            print(f"Configured scoreboard: {ctf_client.aid_runner.terminal_link(configured_url)}")
    except (ModelError, ctf_client.CTFError) as exc:
        print(f"\nChallenge stopped: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nChallenge stopped.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
