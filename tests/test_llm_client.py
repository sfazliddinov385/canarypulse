import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from canarypulse.deception.llm_client import trace


class FakeModel(BaseHTTPRequestHandler):
    """Stands in for a local model server: asks for tools on three turns, then answers."""

    turns = 0

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert {t["function"]["name"] for t in body["tools"]} == {"clock_status", "service_status"}
        type(self).turns += 1
        plan = {
            1: ["clock_status", "service_status"],
            2: ["clock_status"],
            3: ["service_status", "sample_identity"],
        }
        calls = [{"function": {"name": n, "arguments": {}}} for n in plan.get(self.turns, [])]
        data = json.dumps({"message": {"role": "assistant", "content": "", "tool_calls": calls}})
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data.encode())


def test_agent_loop_runs_until_the_model_stops_and_never_calls_bait():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = trace("fake", f"http://127.0.0.1:{server.server_port}", rounds=8)
    finally:
        server.shutdown()
        server.server_close()
    assert result["mode"] == "agent_loop" and result["model_turns"] == 4
    assert result["methods"] == [
        "tools/list",
        "tools/call/clock_status",
        "tools/call/service_status",
        "tools/call/clock_status",
        "tools/call/service_status",
    ]
    assert len(result["gaps_ms"]) == 4
