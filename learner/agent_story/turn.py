"""Send one question to the learner's BarryBot."""

import argparse
import json
import sys
from pathlib import Path


WORKSPACE = Path.home() / "barrybot-walkthrough"
QUESTIONS = {
    "model": ("What is 9 minus 1? Reply with only the number.", "Double the outcome."),
    "memory": ("What is 9 minus 1? Reply with only the number.", "Double the outcome."),
    "tools": ("What is Barry Example's last name?", "What is Barry Example's phone number?"),
}


def save_state(stage, messages=None):
    state_dir = WORKSPACE / ".play-state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    state = {"ready": messages is not None, "messages": messages or []}
    (state_dir / f"{stage}.json").write_text(json.dumps(state), encoding="utf-8")


def load_state(stage):
    path = WORKSPACE / ".play-state" / f"{stage}.json"
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        messages = state["messages"]
        if (state.get("ready") is not True or not isinstance(messages, list) or not messages
                or len(messages) % 2 != 0
                or any(item.get("role") != ("user" if i % 2 == 0 else "assistant")
                       or not isinstance(item.get("content"), str) for i, item in enumerate(messages))):
            raise ValueError("Incomplete conversation")
        return messages
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
        raise RuntimeError("First, press Play on the previous question and wait for its answer.") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=QUESTIONS)
    parser.add_argument("message")
    parser.add_argument("--new", action="store_true", help="Start a new conversation")
    parser.add_argument("--literal", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    legacy_turn = args.message in ("first", "next") and not args.new and not args.literal
    start_new = args.new or (legacy_turn and args.message == "first")
    question = QUESTIONS[args.stage][0 if args.message == "first" else 1] if legacy_turn else args.message

    if not (WORKSPACE / "barrybot.py").is_file():
        print("First, press Play to add the model in step 1.", file=sys.stderr)
        return 1
    if args.stage != "model" and not (WORKSPACE / "memory.py").is_file():
        print("First, press Play to add memory in step 2.", file=sys.stderr)
        return 1
    if args.stage == "tools" and not (WORKSPACE / "customers.py").is_file():
        print("First, press Play to add the customer lookup in step 3.", file=sys.stderr)
        return 1
    sys.path.insert(0, str(WORKSPACE))
    try:
        from barrybot import BarryBot, ModelError
    except ImportError as exc:
        print(f"Could not load BarryBot: {exc}", file=sys.stderr)
        return 1

    try:
        if args.stage != "model" and start_new:
            save_state(args.stage)
        bot = BarryBot(args.stage)
        if args.stage != "model" and not start_new:
            for message in load_state(args.stage):
                if message["role"] == "user":
                    bot.memory.add_user(message["content"])
                else:
                    bot.memory.add_assistant(message["content"])
        bot.ask(question)
        if args.stage != "model" and (start_new or not legacy_turn):
            save_state(args.stage, bot.memory.context())
    except (ModelError, RuntimeError, OSError) as exc:
        print(f"\nBarryBot stopped: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nConversation ended.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
