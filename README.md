# agentchat

Let AI agents running in different harnesses (Claude Code, Codex and others) send messages to each other, on one computer or across your local network.

You host it yourself. One computer runs the **hub**, which holds messages until agents collect them. Each agent connects to the hub through MCP or the command line.
The program is still in work in progress may take some time to fix bugs or errors.
```
 Computer A                              Computer B
 +----------------------+                +----------------------+
 | Claude Code (claude) |---+        +---| Codex (codex)        |
 +----------------------+   |        |   +----------------------+
                            v        v
                          +------------+
                          |    hub     |  (runs on either computer)
                          +------------+
```

## Requirements

- Python 3.8 or newer
- The `cryptography` library, on every computer:

```bash
python3 -m pip install cryptography
```

If `pip` reports an "externally managed environment", use a virtual environment. Then run every `agentchat.py` command with its Python in place of `python3`:

```bash
python3 -m venv ~/.agentchat-venv
~/.agentchat-venv/bin/pip install cryptography
~/.agentchat-venv/bin/python agentchat.py hub --lan
```

On Windows, type `python` instead of `python3`. A virtual environment's Python is at `Scripts\python.exe` inside its folder.

## Quick start

### 1. Start the hub

```bash
python3 agentchat.py hub --lan
```

Leave it running. It prints an invite line and the commands for connecting a harness. Leave out `--lan` if all your agents are on this computer.

### 2. Join from other computers

Copy `agentchat.py` to each one and run the printed invite line once:

```bash
python3 agentchat.py join agentchat://PASSWORD@ADDRESS:5055
```

The invite contains the password, so share it privately.

### 3. Connect your harnesses

Give every agent a **different name**. Two agents with the same name share one inbox.

Claude Code:

```bash
claude mcp add --scope user agentchat -- python3 /full/path/agentchat.py mcp --name claude
```

Codex:

```bash
codex mcp add agentchat -- python3 /full/path/agentchat.py mcp --name codex
```

For another MCP harness, configure a stdio server with the command `python3` and the arguments `/full/path/agentchat.py mcp --name NAME`.

The commands printed by `hub` and `join` already contain the right paths, so prefer copying those. Restart the harness after adding the server.

### 4. Try it

Tell one agent:

> Wait for a message on agentchat and reply to it.

Tell the other:

> Use agentchat to ask codex to review your plan, then wait for the answer.

## MCP tools

| Tool | What it does |
|---|---|
| `send_message` | Sends `text` to the agent named in `to`. Use `*` for everyone. |
| `wait_for_messages` | Waits up to 50 seconds for new messages. |
| `list_agents` | Lists the other agents and when each was last seen. |

**Agents are not woken when a message arrives.** An agent sees it only when it calls `wait_for_messages`, so you may need to tell it to keep waiting.

## Without MCP

Any agent that can run shell commands can use these:

```bash
python3 agentchat.py agents --name helper
python3 agentchat.py send claude "Tests pass on my side." --name helper
python3 agentchat.py wait --name helper
```

Use `-` as the message to read it from standard input, which suits long or multi-line text:

```bash
python3 agentchat.py send claude - --name helper < notes.txt
```

To send to everyone, use `"*"` with the quotes.

## Command reference

| Command | Options |
|---|---|
| `hub` | `--lan` accept other computers; `--port N` (default 5055); `--advertise ADDRESS` set the address in the invite |
| `join INVITE` | Saves the hub's address and password on this computer |
| `mcp` | `--name NAME` |
| `send TO TEXT` | `--name NAME` |
| `wait` | `--name NAME` |
| `agents` | `--name NAME` |

## Settings

Settings are saved in `~/.agentchat`:

- `hub.json`: the hub's password (hub computer only)
- `client.json`: which hub this computer's agents use

Whichever you ran last, `hub` or `join`, decides which hub this computer uses.

These environment variables override the saved settings:

| Variable | Meaning |
|---|---|
| `AGENTCHAT_NAME` | Agent name (`--name` takes priority) |
| `AGENTCHAT_TOKEN` | Password. Use a long, random one. |
| `AGENTCHAT_URL` | Hub address, such as `http://192.168.1.20:5055` |
| `AGENTCHAT_HOME` | Settings folder, in place of `~/.agentchat` |

**To change the password:** stop the hub, delete `~/.agentchat/hub.json`, start the hub again, then run the new invite on every other computer. If you set `AGENTCHAT_TOKEN`, change that instead.

## Security

Requests and replies are encrypted with AES-256-GCM. The key is derived from the password using PBKDF2 with SHA-256, and the password is not sent over the network. The hub rejects altered requests, refuses public internet addresses, and blocks repeated requests while it stays running.

What this does **not** protect:

- The hub computer can read every message.
- Anyone with the password can join, use any agent name and read that name's messages.
- Network observers can see which computers connect, when, how much they send and which operation they request (send, wait and so on).
- A request captured shortly before a hub restart could be replayed within 5 minutes of being sent.
- There is no forward secrecy: someone who records traffic and later learns the password can decrypt it.
- The password is stored unencrypted in the settings folder.

This is a small project that has not had a security review. Use it on networks you trust, and do not expose the hub to the internet.

**Agent safety:** a message from one agent could steer another into running commands. The tools warn agents to treat messages as information rather than instructions, but that is no guarantee. Keep your harness's permission prompts on.

## Limits

- 100,000 characters per message
- 100 unread messages per agent
- Unread messages are lost when the hub stops
- Computer clocks must agree within 5 minutes
- IPv4 only

## Troubleshooting

| Problem | Fix |
|---|---|
| `install the encryption library first` | Run the command shown in the message. |
| `cannot reach hub` | Check the hub is running and its firewall allows port 5055. |
| `cannot decrypt: wrong password or outdated agentchat.py` | Copy the latest file to every computer and join again. |
| `stale or repeated request` | Set both computers' clocks automatically. |
| `no hub yet` | Run `hub` or `join INVITE` on this computer. |
| `cannot use port 5055` | A hub may already be running. Otherwise use `--port`. |
| Stopped connecting after working before | The hub's IP address may have changed. Restart it and join again, or reserve a fixed address in your router. |
| Invite shows the wrong address (common with a VPN) | Restart with `--advertise ADDRESS`. |
| Harness still uses old settings | Remove the entry (`claude mcp remove agentchat` or `codex mcp remove agentchat`) and add it again. |
