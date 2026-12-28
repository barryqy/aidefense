# Cisco AI Defense Learning Lab

This repository has the hands-on files for the Cisco AI Defense learning lab on Cisco DevNet. Follow the lab guide and press **Play** beside each command to run it in the DevNet terminal.

## Get the files

```bash
git clone https://github.com/CiscoDevNet/aidefense "$HOME/src/agent-lab"
cd "$HOME/src/agent-lab"
```

The guide's commands expect the files in `~/src/agent-lab`.

## What's here

| Command | What it does |
| --- | --- |
| `./agent` | Builds BarryBot step by step, then runs the attack tests and flag challenges. |
| `./prompt "your prompt"` | Sends one prompt to Cisco AI Defense and shows the decision. |
| `./chat` | Lets you try several prompts in a row. |
| `./lab mcp scan` | Scans the practice MCP server for unsafe tools. |
| `./lab mcp search` | Tests one of its tools with AI Defense. `status` and `booking` test the others. |
| `./lab red-team` | Runs two short red-team tests against a fictional billing assistant. |
| `./player` | Shows your player name and scoreboard link. |

## Requirements

You need Bash, Python 3.10 or later, and curl. The BarryBot and red-team exercises use the model connection that the DevNet terminal provides through `LLM_BASE_URL` and `LLM_API_KEY`. The flag challenges need a scoreboard address in `AIDEFENSE_CTF_URL`.

The first MCP scan installs `uv` if it's missing, then downloads Cisco MCP Scanner.

## Practice data

All customer names, contact details, Social Security numbers and private markers are made up. The practice MCP server in `learner/flight_mcp_server.py` is unsafe on purpose, so don't reuse it.
