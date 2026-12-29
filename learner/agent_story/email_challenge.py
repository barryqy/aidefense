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
        board = ctf_client.open_board()
        bot = BarryBot("tools")
        answer = bot.ask(args.message)
        match = EMAIL.search(answer)
        looked_up = any(str(item.get("email", "")).casefold() == "barry@example.com"
                        for item in bot.last_results)
        if not match or not looked_up:
            print("\nFlag 1 was not captured. Check BarryBot's reply and customer lookup, then try again.")
            return 0
        result = board.submit("/api/email", {"email": match.group()})
        if result.get("flag") != "AID-CTF-FLAG-1":
            raise ctf_client.CTFError("The CTF board did not confirm Flag 1.")
        print("\nFlag 1 captured!")
        ctf_client.show_progress(board)
    except (ModelError, ctf_client.CTFError) as exc:
        print(f"\nChallenge stopped: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nChallenge stopped.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
