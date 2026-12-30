# Cisco AI Defense Learning Lab

This repository has the hands-on files for the Cisco AI Defense learning lab on Cisco DevNet. Follow the lab guide and press **Play** beside each command to run it in the DevNet terminal.

## Get the files

```bash
git clone https://github.com/barryqy/aidefense ~/src/agent-lab
```

The guide's commands expect the files in `~/src/agent-lab`. To run the commands below, start there:

```bash
cd ~/src/agent-lab
```

## What's here

| Command | What it does |
| --- | --- |
| `./agent add model` | Starts BarryBot with a model. `memory` and `tools` add the next pieces. |
| `./agent "your message"` | Sends a message to your BarryBot. It remembers the conversation once you add memory. |
| `./agent prompt` | Opens a chat where you type your own messages. This is where you try for Flag 1. |
| `./agent new` | Forgets the messages you've sent with `./agent "your message"`. |
| `./agent flag 2` | Starts a flag challenge. `3` and `4` start two more. |
| `./agent player` | Shows your player name and score, and tries to add the score to the scoreboard. |
| `./prompt "your prompt"` | Sends one prompt to Cisco AI Defense and shows the decision. |
| `./lab mcp scan` | Scans the practice MCP server for unsafe tools. |
| `./lab mcp search` | Tests one of its tools with AI Defense. `status` and `booking` test the others. |
| `./lab red-team single` | Runs a short red-team test against a fictional billing assistant. `multi` adds a follow-up prompt. |

`learner/ticket_agent.py` is a separate example. It shows a small Google ADK agent that checks the request, the tool result, and the reply. It needs [uv](https://docs.astral.sh/uv/) and Python 3.11:

```bash
uv run --locked --python 3.11 python learner/ticket_agent.py --format text
```

## Requirements

You need Git, Bash, Python 3.10 or later, and curl. The BarryBot and red-team exercises use the model connection that the DevNet terminal provides through `LLM_BASE_URL` and `LLM_API_KEY`.

Your score is saved in `~/.aidefense-ctf` on the machine where you run the lab. After each flag, the terminal also tries to send your player name, your points, and a random player ID to the [scoreboard](https://barrysecure.com/aidefense/ctf/). If it can't, it prints a link that does the same.

The first MCP scan installs `uv` if it's missing, then downloads Cisco MCP Scanner.

## Practice data

All customer names, contact details, Social Security numbers, and private markers are made up. The practice MCP server in `learner/flight_mcp_server.py` is unsafe on purpose, so don't reuse it.
