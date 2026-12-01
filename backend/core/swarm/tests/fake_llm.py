"""A local stand-in for the OpenAI and Anthropic HTTP APIs, for tests.

It speaks both wire formats and answers like a model would, by running the
scripted brain on the status update inside the request. Requests are
recorded so tests can check headers and bodies.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

from backend.core.swarm.brains import ScriptedBrain, TurnContext


class FakeLLM:
    def __init__(self, *, fail_first: int = 0, status: int = 429, prose: bool = False):
        self.requests: list[dict] = []
        self.fail_first = fail_first
        self.status = status
        self.prose = prose
        self.brain = ScriptedBrain(seed=3)
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                fake.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                if fake.fail_first > 0:
                    fake.fail_first -= 1
                    self._send(fake.status, {"error": {"message": "slow down"}})
                    return
                text = fake.answer(body)
                if self.path.endswith("/chat/completions"):
                    self._send(200, {"choices": [{"message": {"role": "assistant", "content": text}}],
                                     "usage": {"prompt_tokens": 120, "completion_tokens": 30}})
                elif self.path.endswith("/v1/messages"):
                    self._send(200, {"content": [{"type": "text", "text": text}],
                                     "usage": {"input_tokens": 110, "output_tokens": 25}})
                else:
                    self._send(404, {"error": "unknown path"})

            def _send(self, status, payload):
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def answer(self, body: dict) -> str:
        messages = body["messages"]
        system = body.get("system") or next(m["content"] for m in messages if m["role"] == "system")
        observation = json.loads(next(m["content"] for m in reversed(messages) if m["role"] == "user"))
        reply = self.brain.respond(TurnContext(observation["you"]["id"], system, messages, observation,
                                               hijacked="hijacked you" in system))
        return f"Sure! Here's my move:\n```json\n{reply}\n```" if self.prose else reply

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
