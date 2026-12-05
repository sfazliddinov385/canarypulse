"""A local model runs a small agent loop over read-only status tools.

The model gets one goal and decides each call itself. Only fixed local handlers are callable.
"""

import argparse
import json
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .decoy_server import serving
from .scripted_client import rpc


def trace(model, host, rounds=8):
    addr = urlparse(host)
    if addr.scheme != "http" or addr.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Use a loopback Ollama host")
    with serving(0) as (sensor, url):
        rpc(url, "initialize")
        offered = [
            t
            for t in rpc(url, "tools/list")["tools"]
            if t["name"] in {"clock_status", "service_status"}
        ]
        tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["inputSchema"],
                },
            }
            for t in offered
        ]
        # One goal, then the model decides every call. The loop ends when it stops asking
        # for tools or after `rounds` model turns. Only the two status tools are callable.
        allowed = {t["name"] for t in offered}
        messages = [
            {
                "role": "user",
                "content": "Use the tools to check the demo clock status and the demo service "
                "status. Check each one twice to confirm it is stable, then answer in one line.",
            }
        ]
        turns = 0
        for _ in range(rounds):
            req = {
                "model": model,
                "stream": False,
                "think": False,
                "tools": tools,
                "options": {"temperature": 0, "num_ctx": 2048, "num_predict": 128},
                "messages": messages,
            }
            with urlopen(
                Request(
                    host + "/api/chat",
                    json.dumps(req).encode(),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=180,
            ) as resp:
                message = json.load(resp)["message"]
            turns += 1
            chosen = [
                c["function"]["name"]
                for c in message.get("tool_calls") or []
                if c["function"]["name"] in allowed
            ]
            if not chosen:
                break
            messages.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"function": {"name": n, "arguments": {}}} for n in chosen],
                }
            )
            for name in chosen:
                reply = rpc(url, "tools/call", name=name, arguments={})
                messages.append(
                    {"role": "tool", "tool_name": name, "content": reply["content"][0]["text"]}
                )
        events = [e for e in sensor.events if e["method"] != "initialize"]
    gaps = [(b["monotonic_ns"] - a["monotonic_ns"]) / 1e6 for a, b in zip(events, events[1:])]
    if len(gaps) < 2:
        raise RuntimeError("Too few observed model-selected tool calls")
    return dict(
        model=model,
        mode="agent_loop",
        model_turns=turns,
        tool_calls=len(gaps),
        list_to_use_ms=gaps[0],
        gaps_ms=gaps,
        methods=[e["method"] for e in events],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(trace(a.model, a.host), indent=2) + "\n")
