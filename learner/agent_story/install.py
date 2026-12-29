"""Add one component to the learner's BarryBot workspace."""

import argparse
import shutil
import sys
from pathlib import Path


SOURCE = Path(__file__).resolve().parent
# Earlier versions of the lab used ~/barrybot-walkthrough. Leave that copy alone.
WORKSPACE = Path.home() / "barrybot"
COMPONENTS = {
    "model": ("model.py", "barrybot.py"),
    "memory": ("memory.py",),
    "tools": ("customers.py",),
}


def add_file(name):
    source = SOURCE / name
    target = WORKSPACE / name
    try:
        with source.open("rb") as src, target.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    except FileExistsError:
        if not target.is_file():
            raise RuntimeError(f"{name} exists but is not a file.")
        print(f"Kept your existing {name}.")
        return
    print(f"Added {name}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", choices=COMPONENTS)
    component = parser.parse_args().component
    try:
        if component != "model" and not all((WORKSPACE / name).is_file() for name in COMPONENTS["model"]):
            print("Start with the model in step 1, then add memory in step 2 and tools in step 3.", file=sys.stderr)
            return 1
        if component == "tools" and not (WORKSPACE / "memory.py").is_file():
            print("Add memory in step 2 first.", file=sys.stderr)
            return 1
        WORKSPACE.mkdir(parents=True, exist_ok=True)
        for name in COMPONENTS[component]:
            add_file(name)
        (WORKSPACE / ".conversation.json").unlink(missing_ok=True)
    except (OSError, RuntimeError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        print(f"Could not add the component: {detail}", file=sys.stderr)
        return 1
    print(f"Workspace: {WORKSPACE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
