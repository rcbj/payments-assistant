# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
"""Sets up the demo: a realm of its own in Iya-STS, Alice and an administrator,
the assistant (by setup/register.py, as anywhere else), and agentgateway in
front of a payroll service. It can be run again.

What the gateway needs is docs/v1.3.x/external-authorization.md of Iya-STS,
"With token exchange": the gateway is an application that asks Iya-STS about
each request, and exchanges the assistant's token for one of the service's.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "setup"))
import register  # noqa: E402

LIBRARY = register.fetched(register.HERE / "generated" / "library")
sys.path.insert(0, str(LIBRARY / "scripts"))
from configure_agent import Setup  # noqa: E402
from configure_iya_sts import AdminTransactions, _json_call, _mint_admin_token, admin_call  # noqa: E402
from trust_chain import save_trust_chain  # noqa: E402

REALM = "demo"
ALICE, ADMIN = "alice", "demo-admin"
ASKS, SERVICE, CLIENT = "gateway-asks", "payroll-service", "payments-assistant"
AGENT = json.loads((register.HERE / "payments-assistant.json").read_text(encoding="utf-8"))
GATEWAY, SERVER = AGENT["service"]["clientId"], AGENT["service"]["authorizationServer"]
SCOPES = AGENT["service"]["scopes"]
AT_GATEWAY, AT_SERVICE = AGENT["service"]["resource"], "https://payroll-service.example.com/"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
GATEWAY_FILES, ASSISTANT_FILES, PAYROLL_FILES = (Path("/run/demo") / one for one in ("gateway", "assistant", "payroll"))
PAYROLL_PORT = 9700
# The realm's policy passes a gateway's question on. What an agent may do is
# then its delegation's to say, and a person's.
POLICY = """namespace demo {
    attribute protocol { category = environmentCat
        id = "urn:sts:xacml:protocol" type = string }
    policy gateway {
        apply firstApplicable
        target clause protocol == "authzen"
        rule all { permit }
    }
}"""


def admin(base, ca, secret):
    """The library's set-up acts, on one realm."""
    def send(url, method, headers, payload):
        return _json_call(url, ca, method, headers, payload)
    transactions = AdminTransactions(base, send)
    tokens = {}

    def token(security=False):
        if security not in tokens:
            tokens[security] = _mint_admin_token(base, ca, secret, "admin:read admin:security" if security else "admin:read admin:write")
        return tokens[security]

    def get(path, private=True):
        answer = (admin_call(transactions, send, base, token(), path, None, "GET") if private
                  else send(path if path.startswith("https:") else base + path, "GET", {"accept": "application/json"}, None))
        if answer["status"] != 200:
            raise RuntimeError(f"GET {path} answered {answer['status']}: {json.dumps(answer['body'])[:300]}")
        return answer["body"]
    return Setup(base, lambda path, body, security: admin_call(transactions, send, base, token(security), path, body), get)


def waited(origin, file):
    """The certificates Iya-STS shows, once it answers."""
    for _ in range(180):
        try:
            save_trust_chain(origin, str(file))
            ca = file.read_text(encoding="utf-8")
            if _json_call(origin + "/.well-known/openid-configuration", ca)["status"] == 200:
                return ca
        except (OSError, RuntimeError):
            pass
        time.sleep(1)
    raise RuntimeError(f"Iya-STS does not answer at {origin}")


def realm(root, base, ca, secret):
    # agentgateway takes no key set with a kind of key it does not know.
    root.act("/realms/create", {"id": REALM, "domain": "demo.example.net", "name": "Payments assistant demo", "overrides": {
        "keys.signingAlgorithms": "RS256,ES384", "authzen.extAuthz": True, "authzen.callerAuthentication": "mtls"}}, f"the realm {REALM}", ("already", "exists"))
    here = admin(base, ca, secret)
    for name in (ALICE, ADMIN):
        here.act("/users/create", {"username": name, "invent": False, "credential": "none", "attributes": {
            "cn": name, "sn": name, "displayName": name.capitalize(), "mail": f"{name}@demo.example.net"}}, f"the person {name}", ("already", "exists"))
    here.act("/rbac/grant", {"username": ADMIN, "role": "write"}, f"{ADMIN} as the realm's administrator")
    return here


def gateway(here, kept):
    """What the gateway and the service behind it need, beside what
    setup/register.py registered."""
    there = [AT_SERVICE + one for one in SCOPES]
    here.application(SERVICE, "Payroll service", {
        "oauthTokenEndpointAuthMethod": "client_secret_basic", "oauthClientSecret": kept("payroll-secret"),
        "oauthAudience": [AT_SERVICE], "oauthPermissionBaseUri": AT_SERVICE, "oauthPermission": SCOPES,
        "appAllowedToActOnBehalfOf": [GATEWAY, CLIENT]})
    here.act("/applications/set", {"application": SERVICE, "attribute": "oauthResourceAuthorizationServer", "value": SERVER}, f"{SERVICE} behind {SERVER}")
    for attribute, values in {
        "oauthGrantType": [EXCHANGE], "appDelegationSemantics": ["delegation"], "appAllowedToDelegateTo": [SERVICE],
        "oauthAllowedScope": there, "oauthDelegatedPermission": there, "appExtAuthzRule": rules(),
    }.items():
        for value in values:
            here.add(GATEWAY, attribute, value)
    # The assistant's application names its gateway, which may then exchange
    # its tokens on the delegation Alice gave the assistant.
    for attribute, values in {"oauthAgentGateway": [GATEWAY], "appAllowedToDelegateTo": [SERVICE], "oauthAllowedScope": there, "oauthDelegatedPermission": there}.items():
        for value in values:
            here.add(CLIENT, attribute, value)
    # The gateway asks with a certificate of this realm.
    here.application(ASKS, "Gateway, asking Iya-STS", {
        "oauthTokenEndpointAuthMethod": "client_secret_basic", "oauthClientSecret": kept("asks-secret"), "oauthGrantType": ["client_credentials"],
        "appAuthzenApplication": [GATEWAY]})
    entry = here.get(f"/applications?application={ASKS}")
    dn = entry.get("dn") or (entry.get("application") or {}).get("dn")
    here.act("/groups/add-member", {"group": "authzen-peps", "member": dn}, "the gateway as one that may ask", ("already", "member"))
    here.act("/xacml/import-alfa", {"name": "demo-gateway", "alfa": POLICY}, "the realm's policy", ("already", "exists"))
    here.act("/xacml/set-root", {"name": "demo-gateway"}, "that policy as the realm's")


def rules():
    """Which question each request is."""
    def rule(rpc, action, kind, what, **more):
        return json.dumps({"path": "/payroll/mcp", "method": "POST", "rpc": rpc, **more, "action": action, "type": kind, "id": what})
    opening = [rule(rpc, "list", "mcp-server", AT_SERVICE) for rpc in ("server/discover", "initialize", "notifications/initialized", "ping", "tools/list")]
    return opening + [rule("tools/call", action, "tool", AT_SERVICE + tool, tool=tool)
                      for tool, action in (("payroll-read", "payroll.read"), ("payroll-pay", "payroll.pay"))]


def certificate(here, kept):
    word = kept("certificate-password")
    made = here.act("/applications/issue-tls-client-certificate", {"application": ASKS, "password": word, "keyAlg": "ec-p384", "label": "demo"}, "the gateway's certificate", ())
    key = subprocess.run(["openssl", "pkey", "-passin", "env:WORD"], input=made["files"]["key"]["text"], capture_output=True, text=True,
                         env={**os.environ, "WORD": word}, check=True).stdout
    chain = made["certificate"].get("chainPem") or []
    return "\n".join([made["certificate"]["certificatePem"], *([chain] if isinstance(chain, str) else chain)]), key


def configuration(base, model):
    """agentgateway's, for its MCP listener and the model behind it."""
    issuer, host = f"{base}/{SERVER}", base.split("/")[2]
    root = {"root": "/gateway/ca.pem"}
    token = {"mode": "strict", "issuer": issuer, "audiences": [AT_GATEWAY], "jwks": {"url": issuer + "/oauth2/jwks"},
             # A token bound to a key comes under the word DPoP.
             "location": {"expression": 'request.headers["authorization"].regexReplace("(?i)^(bearer|dpop) +", "")'}}
    exchange = {"host": host, "path": f"/realm/{REALM}/{SERVER}/oauth2/token", "policies": {"backendTLS": root},
                "subjectToken": {"source": {"expression": "jwt.rawToken.unredacted()"}},
                "clientAuth": {"method": "clientSecretBasic", "clientId": GATEWAY, "clientSecret": {"file": "/gateway/client-secret"}},
                "audiences": [AT_SERVICE], "scopes": [AT_SERVICE + one for one in SCOPES], "cache": {"maxEntries": 0}}
    return {
        "gateways": {"default": {"port": 3000}, "models": {"port": 4000}},
        "mcp": {
            "gateways": "default", "statefulMode": "stateless", "prefixMode": "never", "failureMode": "failClosed",
            "policies": {"jwtAuth": {**token, "preserveToken": True}, "extAuthz": {
                "host": host, "policies": {"backendTLS": {**root, "cert": "/gateway/asks.crt", "key": "/gateway/asks.key"}}, "protocol": {"grpc": {}},
                "failureMode": "deny", "includeRequestBody": {"maxRequestBytes": 65536, "packAsBytes": True}}},
            "endpoints": [{"path": "/payroll/mcp", "targets": [{"name": "payroll", "mcp": {"host": f"http://localhost:{PAYROLL_PORT}/mcp"},
                                                                "policies": {"backendAuth": {"oauthTokenExchange": exchange}}}]}]},
        "llm": {"gateways": "models", "policies": {"jwtAuth": token}, "models": [{
            "name": "demo", "provider": {"custom": {"formats": [{"type": "completions"}]}},
            "params": {"baseUrl": model["url"], "model": model["name"], "apiKey": {"file": "/gateway/model-key"}}}]},
    }


def delegate(here):
    """What Alice lets the assistant do, for a day. She can end or change it on
    the portal, and grant it anew there."""
    dn, _ = here.person(ALICE)
    rows = here.get("/agents?q=" + AGENT["displayName"].replace(" ", "%20"))["agents"]
    agent = next(one["id"] for one in rows if one["displayName"] == AGENT["displayName"] and one["lifecycle"] == "active")
    held = here.get("/agent-delegations").get("relationships") or []
    if any(one.get("delegate") == f"urn:uuid:{agent}" and one.get("status") == "active" for one in held):
        print("Alice's delegation: already there")
        return agent
    own = here.get("/.well-known/openid-configuration", False)["issuer"] + "/resource"
    audiences = [AT_GATEWAY, AT_SERVICE, own]
    scopes = [at + one for at in (AT_GATEWAY, AT_SERVICE) for one in SCOPES] + ["openid"]
    here.act("/agent-delegations/grant", {
        "delegator": dn, "delegate": f"urn:uuid:{agent}", "sponsor": dn, "scopes": scopes, "heldScopes": scopes, "audiences": audiences, "resources": audiences,
        "operations": ["list", "payroll.read", "payroll.pay"], "approval": "none", "depth": 2,
        "expiresAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 24 * 3600))}, "Alice's delegation", ())
    return agent


def main():
    origin, page, secret = os.environ["DEMO_STS"], os.environ["DEMO_ASSISTANT"], os.environ["STS_ADMIN_API_CLIENT_SECRET"]
    base = f"{origin}/realm/{REALM}"

    def kept(name):
        file = PAYROLL_FILES / name
        if not file.exists():
            register.private(file, os.urandom(24).hex())
        return file.read_text(encoding="utf-8")

    ca = waited(origin, GATEWAY_FILES / "ca.pem")
    here = realm(admin(origin, ca, secret), base, ca, secret)
    here.classes({"list": {"class": "read"}})
    asked = json.loads((HERE / "assistant.json").read_text(encoding="utf-8"))
    asked.update(publicUrl=page, listen=f"0.0.0.0:{page.rsplit(':', 1)[1]}")
    Path("/tmp/assistant.json").write_text(json.dumps(asked), encoding="utf-8")
    registered = [sys.executable, "-B", str(register.HERE / "register.py"), "--library", str(LIBRARY), "--idp", base, "--owner", ALICE,
                  "--assistant", "/tmp/assistant.json", "--out", str(ASSISTANT_FILES)]
    subprocess.run(registered, check=True, stdout=subprocess.DEVNULL)
    print("the assistant: registered")
    gateway(here, kept)
    delegate(here)
    # Now that a delegation names a payment, its details are checked too.
    subprocess.run(registered, check=True, stdout=subprocess.DEVNULL)

    scripted = not os.environ.get("MODEL_URL")
    key = kept("model-key") if scripted else os.environ.get("MODEL_KEY") or "none"
    model = {"url": f"http://localhost:{PAYROLL_PORT}/v1", "name": "scripted"} if scripted else {"url": os.environ["MODEL_URL"].rstrip("/"), "name": os.environ["MODEL_NAME"]}
    cert, private_key = certificate(here, kept)
    for name, text in {"asks.crt": cert, "asks.key": private_key, "model-key": key, "client-secret": (ASSISTANT_FILES / "service-secret").read_text(encoding="utf-8").strip(),
                       "config.yaml": json.dumps(configuration(base, model), indent=2)}.items():
        register.private(GATEWAY_FILES / name, text)
    (PAYROLL_FILES / "ca.pem").write_text(ca, encoding="utf-8")
    register.private(PAYROLL_FILES / "payroll.json", json.dumps({
        "port": PAYROLL_PORT, "introspection": here.get("/.well-known/openid-configuration", False)["introspection_endpoint"], "ca": str(PAYROLL_FILES / "ca.pem"),
        "clientId": SERVICE, "clientSecret": kept("payroll-secret"), "audience": AT_SERVICE, "modelKey": kept("model-key")}))
    print(f"""
Ready. Sign in with any password. The browser warns about the certificate of
{origin} once.

  the assistant      {page}   as {ALICE}
  Alice's approvals  {base}/portal/agent-approvals
  what she allows    {base}/portal/agent-delegations
  the console        {base}/admin   as {ADMIN}
  the model          {'a script that knows a few requests' if scripted else model['name'] + ' at ' + model['url']}

  Summarize this week's payroll exceptions.
  Pay Acme for invoice 1042.
""", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
