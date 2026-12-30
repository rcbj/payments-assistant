# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
"""The demo's payroll service, and a scripted model.

/mcp             the payroll service, over MCP. It asks Iya-STS whether the
                 token of each request stands and is for it, and pays only what
                 a person approved, once. Nothing is really paid.
/v1/...          a model of a few requests, in the chat completions API. It is a
                 table and no language model. MODEL_URL puts a real one in its
                 place (docs/demo.md).

    python3 payroll.py payroll.json
"""

import base64
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

TEXT = {"type": "string"}
BILL = ("payee", "amount", "currency", "invoice")
TOOLS = [
    {"name": "payroll-read", "description": "Reads this week's payroll exceptions.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "payroll-pay", "description": "Pays a bill. Acme Ltd's bills are 100.00 USD each.",
     "inputSchema": {"type": "object", "properties": dict.fromkeys(BILL, TEXT), "required": list(BILL), "additionalProperties": False}},
]
EXCEPTIONS = [{"id": "ex-1", "text": "Two overtime entries lack a manager's approval."}]
# What the scripted model does about a message with these words in it.
SCRIPT = [
    ("payroll exceptions", "payroll-read", {}, "This week: "),
    ("invoice 1042", "payroll-pay", {"payee": "Acme Ltd", "amount": "100.00", "currency": "USD", "invoice": "1042"}, "Paid: "),
    ("invoice 1043", "payroll-pay", {"payee": "Acme Ltd", "amount": "100.00", "currency": "USD", "invoice": "1043"}, "Paid: "),
]


def approved(arguments, claims):
    """Whether a person approved exactly this call."""
    details = claims.get("authorization_details") or []
    said = details[0] if isinstance(details, list) and details else {}
    more = said.get("details") or {}
    return bool(said) and set(arguments) == set(BILL) and all(said.get(name, more.get(name)) == value for name, value in arguments.items())


class Payroll:
    def __init__(self, introspect):
        self.introspect = introspect
        self.lock = threading.Lock()
        self.spent = set()
        self.payments = []

    def call(self, name, arguments, claims):
        """The tool's answer, or None where it is refused."""
        if name == "payroll-read":
            return {"exceptions": EXCEPTIONS}
        if name != "payroll-pay" or not approved(arguments, claims):
            return None
        with self.lock:
            # One approval is one payment.
            if claims["token"] in self.spent:
                return None
            self.spent.add(claims["token"])
            self.payments.append(arguments)
        print("paid:", json.dumps(arguments), flush=True)
        return {"paid": arguments}

    def answer(self, message, claims):
        method, params = message.get("method"), message.get("params") or {}
        if method == "initialize":
            return {"result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "payroll", "version": "1"}}}
        if method == "ping":
            return {"result": {}}
        if method == "tools/list":
            return {"result": {"tools": TOOLS}}
        if method != "tools/call":
            return {"error": {"code": -32601, "message": "No such method."}}
        done = self.call(params.get("name"), params.get("arguments") or {}, claims)
        if done is None:
            return {"result": {"isError": True, "content": [{"type": "text", "text": "Refused: nobody approved this payment, or it was made already."}]}}
        return {"result": {"content": [{"type": "text", "text": json.dumps(done)}], "structuredContent": done}}


def introspection(config):
    """Asks Iya-STS about a token (RFC 7662), as the payroll application."""
    trust = ssl.create_default_context(cafile=config["ca"])
    basic = base64.b64encode(f"{config['clientId']}:{config['clientSecret']}".encode()).decode()

    def ask(token):
        request = Request(config["introspection"], urlencode({"token": token}).encode(), {"Authorization": f"Basic {basic}"})
        with urlopen(request, context=trust, timeout=10) as answer:
            said = json.load(answer)
        audience = said.get("aud")
        mine = [audience] if isinstance(audience, str) else audience
        return {**said, "token": token} if said.get("active") is True and mine == [config["audience"]] else None
    return ask


def next_message(messages, offered):
    """What the scripted model says next."""
    asked = max((i for i, one in enumerate(messages) if one.get("role") == "user"), default=-1)
    said = str(messages[asked].get("content")) if asked >= 0 else ""
    results = [one for one in messages[asked + 1:] if one.get("role") == "tool"]
    for words, tool, arguments, after in SCRIPT:
        if words in said.lower():
            if results:
                text = str(results[-1].get("content"))
                return {"role": "assistant", "content": text if text.startswith("Error") else after + text}
            if tool in offered:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": f"call-{len(messages)}", "type": "function", "function": {"name": tool, "arguments": json.dumps(arguments)}}]}
            return {"role": "assistant", "content": f"I was not offered the tool {tool}."}
    return {"role": "assistant", "content": "I am a script and know a few requests, such as \"Summarize this week's payroll exceptions.\" and \"Pay Acme for invoice 1042.\""}


def handler(payroll, model_key):
    class Handler(BaseHTTPRequestHandler):
        def send(self, status, value=None):
            body = b"" if value is None else json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            try:
                text = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
                if self.path == "/v1/chat/completions":
                    # The gateway's key for it. A person's token never comes here.
                    if token != model_key:
                        return self.send(401, {"error": {"message": "Not the model's key."}})
                    asked = json.loads(text)
                    said = next_message(asked["messages"], [one["function"]["name"] for one in asked.get("tools") or []])
                    return self.send(200, {"id": "scripted", "object": "chat.completion", "created": 0, "model": "scripted",
                                           "choices": [{"index": 0, "message": said, "finish_reason": "tool_calls" if said.get("tool_calls") else "stop"}],
                                           "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
                if self.path.rstrip("/") != "/mcp":
                    return self.send(404)
                claims = payroll.introspect(token) if scheme.lower() in ("bearer", "dpop") and token else None
                if not claims:
                    return self.send(401, {"error": "invalid_token"})
                message = json.loads(text)
                if "id" not in message:
                    return self.send(202)
                return self.send(200, {"jsonrpc": "2.0", "id": message["id"], **payroll.answer(message, claims)})
            except Exception as err:  # one request's trouble is not the service's
                print("a request failed:", repr(err), file=sys.stderr, flush=True)
                return self.send(500, {"error": "server_error"})

        def do_GET(self):
            self.send(405)

        def log_message(self, *_):
            pass
    return Handler


def main():
    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print("the payroll service is ready", flush=True)
    ThreadingHTTPServer(("127.0.0.1", config["port"]), handler(Payroll(introspection(config)), config["modelKey"])).serve_forever()


if __name__ == "__main__":
    main()
