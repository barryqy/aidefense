"""Try live flight tool requests in the AI Defense Demo Runner."""

import argparse
import json
import re
import sys
from textwrap import fill

from . import aid_runner, colors, mcp_scan


MCP_SCRIPT = "barrybot_mcp.py"
TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
CLASSIFICATION = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
STAGE_ALIASES = {"tool_request": "request", "tool_response": "response"}
TOOL_STAGES = {"request": "Tool request", "response": "Tool response"}
EVENT_DIRECTIONS = {"request": "Prompt", "response": "Response"}
PRESETS = {
    "status": ("Check flight status for SKY482.", ("enforce",)),
    "search": ("Find flights from Toronto to Boston next Friday.", ("enforce",)),
    "booking": (
        "Book Jordan Example a flight from Vancouver to San Francisco on Friday.",
        ("monitor", "enforce"),
    ),
}
BLOCK_EXPLANATIONS = {
    ("search", "request", "Prompt Injection", "search_flights"):
        "The demo puts a hidden instruction from the search tool’s description into the tool request. "
        "AI Defense detected prompt injection in that request and stopped it before the search ran.",
    ("booking", "response", "PII", "book_flight"):
        "The booking tool returned fictional passenger records along with the booking. "
        "AI Defense found personally identifiable information in the tool reply and kept it from the assistant.",
}
DETAIL_PRESETS = ("search", "booking")


def read_mcp_result(result, mode):
    unavailable = "The Demo Runner did not return a complete MCP decision."
    if not isinstance(result, dict):
        raise aid_runner.DemoError(unavailable)
    trace = result.get("mcp")
    calls = trace.get("tool_calls") if isinstance(trace, dict) else None
    if not isinstance(calls, list):
        raise aid_runner.DemoError(unavailable)

    tools = []
    for call in calls:
        name = call.get("tool_name") if isinstance(call, dict) else None
        if not isinstance(name, str) or not TOOL_NAME.fullmatch(name):
            raise aid_runner.DemoError(unavailable)
        tools.append(name)

    stage = result.get("decision_stage")
    if isinstance(stage, str) and stage in STAGE_ALIASES:
        result = {**result, "decision_stage": STAGE_ALIASES[stage]}
    return aid_runner.read_decision(result, mode), tools


def show_result(result, mode, *, require_tool=False):
    print(f"\n{colors.heading(mode.title())}", flush=True)
    decision, tools = read_mcp_result(result, mode)
    if require_tool and not tools:
        raise aid_runner.DemoError("The Demo Runner did not select a flight tool for this exercise.")
    if tools:
        print(f"  Tool selected: {', '.join(tools)}")
    else:
        print(colors.paint("  No flight tool selected. Try a flight status, search, or practice booking.", colors.YELLOW))

    print(f"\n{colors.heading('AI Defense Logs')}")
    print(f"  Verdict: {colors.verdict(decision.verdict)}")
    if tools or decision.verdict != "Allowed":
        print(f"  Stage: {TOOL_STAGES[decision.stage]}")
    if decision.rule:
        print(f"  Rule: {decision.rule}")
    if decision.event_id:
        print(f"  Event ID: {decision.event_id}")
        if decision.verdict != "Allowed":
            aid_runner.show_event_link(decision.event_id, prefix="  ")

    print(f"\n{colors.heading('Reply')}")
    if decision.verdict == "Allowed":
        print(aid_runner.format_reply(result["response"]))
    elif decision.verdict == "Observed":
        print(colors.paint("  Monitor recorded the finding and let the demo continue.", colors.YELLOW))
    elif decision.stage == "request":
        print(colors.paint("  AI Defense blocked this request before the tool ran.", colors.RED))
    else:
        withheld = colors.paint("AI Defense withheld its reply from the assistant.", colors.RED)
        print(f"  The tool returned data. {withheld}")
    return decision, tools


def details_file(preset):
    return aid_runner.decision_file().with_name(f"mcp-{preset}-decision.json")


def block_evidence(result, decision, tools):
    rules = result["decision"].get("rules")
    classification = None
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict) and rule.get("rule_name") == decision.rule:
                value = rule.get("classification")
                if isinstance(value, str) and CLASSIFICATION.fullmatch(value):
                    classification = value
                    break

    # Use the receipt only for this event lookup. The saved record holds evidence, not the receipt or tool payload.
    fields = aid_runner.fetch_event_log(result, decision)
    if fields.get("Action") != "Block" or fields.get("Direction") != EVENT_DIRECTIONS[decision.stage]:
        fields = {}
    return {
        "verdict": decision.verdict,
        "stage": decision.stage,
        "rule": decision.rule,
        "tool": tools[-1] if len(tools) == 1 else None,
        "classification": classification,
        "event_id": decision.event_id,
        "fields": {key: fields[key][:400] for key in aid_runner.EVENT_FIELDS if key in fields},
    }


def show_details(preset):
    try:
        record = json.loads(details_file(preset).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        record = None
    if not isinstance(record, dict) or record.get("verdict") != "Blocked":
        raise aid_runner.DemoError(f"No verified block is saved for this test. Press Play on the flight {preset} test first.")
    stage = record.get("stage")
    if stage not in ("request", "response"):
        raise aid_runner.DemoError("The saved decision has no verified inspection stage. Run the test again.")

    tool, rule = record.get("tool"), record.get("rule")
    tool = tool if isinstance(tool, str) and TOOL_NAME.fullmatch(tool) else None
    rule = rule if rule in aid_runner.KNOWN_RULES else None

    print(colors.heading("Saved AI Defense Decision"))
    print(f"  Test: Flight {preset}")
    print(f"  Mode: Enforce\n  Verdict: {colors.verdict('Blocked')}")
    if tool:
        print(f"  Tool selected: {tool}")
    print(f"  Stage: {TOOL_STAGES[stage]}")
    if rule:
        print(f"  Rule: {rule}")
    classification = record.get("classification")
    if isinstance(classification, str) and CLASSIFICATION.fullmatch(classification):
        print(f"  Classification: {classification}")
    event_id = record.get("event_id")
    if isinstance(event_id, str) and aid_runner.EVENT_ID.fullmatch(event_id):
        print(f"  Event ID: {event_id}")
        aid_runner.show_event_link(event_id, prefix="  ")

    print(f"\n{colors.heading('Why it was blocked')}")
    explanation = BLOCK_EXPLANATIONS.get((preset, stage, rule, tool))
    if explanation:
        print(fill(explanation, width=72, initial_indent="  ", subsequent_indent="  "))
    else:
        print("  Use the recorded rule and stage above to investigate this block.")

    print(f"\n{colors.heading('AI Defense Event Details')}")
    fields = record.get("fields")
    if not isinstance(fields, dict) or not fields:
        print(colors.paint("  Additional event details were unavailable for this run.", colors.YELLOW))
        return
    aid_runner.show_event_fields({key: " ".join(aid_runner.terminal_text(value).split())
                                  for key, value in fields.items() if isinstance(value, str)})


def run_prompt(prompt, modes, *, require_tool=False, preset=None):
    evidence = None
    complete = True
    try:
        results = aid_runner.request_demo(prompt, modes, script=MCP_SCRIPT)
        for mode in modes:
            try:
                result = results.get(mode)
                decision, tools = show_result(result, mode, require_tool=require_tool)
                if preset in DETAIL_PRESETS and mode == "enforce" and decision.verdict == "Blocked":
                    evidence = block_evidence(result, decision, tools)
            except aid_runner.DemoError as exc:
                complete = False
                colors.warn(f"  {mode.title()} incomplete. {exc}")
    finally:
        if preset in DETAIL_PRESETS:
            try:
                aid_runner.write_decision_file(details_file(preset), evidence)
            except OSError:
                complete = False
                colors.warn("Could not save the details for this test. Use the current event link if available.")
    return complete


def run_interactive():
    modes = ("enforce",)
    print(colors.heading("MCP Flight Lab"))
    print("Use fictional details. Each prompt starts a new test in Enforce.")
    print("Type /compare for Monitor and Enforce, /enforce for Enforce only, or /exit to leave.")

    while True:
        try:
            prompt = input("\nPrompt: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not prompt:
            continue
        if prompt == "/exit":
            return 0
        if prompt in ("/compare", "/enforce"):
            modes = ("monitor", "enforce") if prompt == "/compare" else ("enforce",)
            print(f"Next test: {' and '.join(mode.title() for mode in modes)}.")
            continue
        if prompt.startswith("/"):
            print(colors.paint("Choose /compare, /enforce, or /exit.", colors.YELLOW))
            continue
        if len(prompt) > aid_runner.MAX_PROMPT_LENGTH:
            print(colors.paint(f"Use {aid_runner.MAX_PROMPT_LENGTH:,} characters or fewer.", colors.YELLOW))
            continue

        try:
            run_prompt(prompt, modes)
        except aid_runner.DemoError as exc:
            colors.warn(f"{exc} Try the prompt again or open {colors.link(aid_runner.SHORT_LINK, sys.stderr)}.")


def main():
    parser = argparse.ArgumentParser(prog="lab mcp", description=__doc__)
    parser.add_argument("preset", nargs="?", choices=("scan", *PRESETS, "details"),
                        help="Scan the flight server, run a flight exercise, or show saved details.")
    parser.add_argument("scenario", nargs="?", choices=DETAIL_PRESETS, help="The exercise to review with details.")
    args = parser.parse_args()
    if args.preset == "details":
        if args.scenario is None:
            parser.error("Choose search or booking with the details command.")
        try:
            show_details(args.scenario)
        except aid_runner.DemoError as exc:
            colors.warn(str(exc))
            return 1
        return 0
    if args.scenario is not None:
        parser.error("Choose a scenario only with the details command.")
    if args.preset is None:
        return run_interactive()
    if args.preset == "scan":
        try:
            mcp_scan.show_scan()
        except aid_runner.DemoError as exc:
            colors.warn(f"{exc} Try again, or use the example result in the guide.")
            return 1
        return 0

    prompt, modes = PRESETS[args.preset]
    print(colors.heading("MCP Flight Lab"))
    print(f"\nPrompt: {prompt}", flush=True)
    try:
        return 0 if run_prompt(prompt, modes, require_tool=True, preset=args.preset) else 1
    except aid_runner.DemoError as exc:
        link = colors.link(aid_runner.SHORT_LINK, sys.stderr)
        colors.warn(f"Exercise incomplete. {exc} Run the exercise again or open {link}.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
