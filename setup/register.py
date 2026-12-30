#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
"""Register the assistant on a running Iya-STS, and write its configuration.

    export STS_ADMIN_API_CLIENT_SECRET=...
    python3 setup/register.py --idp https://sts.example.com/realm/test --owner alice --out setup/generated

This is set-up, with an administrator's credential. The assistant has no such
credential, and nothing with which it could widen what it may do.

The registration is `scripts/configure_agent.py` of oidc-caep-risc-rust, at the
revision Cargo.toml names. It is fetched with git, or --library names a
checkout. Two files say what is particular to an installation:

  --agent      what is registered: the agent, whom its tokens are for, the
               operations and what each needs (setup/payments-assistant.json);
  --assistant  the assistant's configuration (setup/assistant.json), with the
               scopes by their short names. Whom its tokens are for, and where
               a person approves, are filled in from the registration.

--out receives what the assistant is started with. The model's key is yours to
put there. The script can be run again: it keeps what is there.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def pinned(cargo):
    """The library's address and revision, as this program is built with it."""
    line = re.search(r'^oidc-caep-risc = \{.*$', cargo, re.M)
    found = line and re.search(r'git = "(https://[^"]+)", rev = "([0-9a-f]{40})"', line.group())
    if not found:
        raise RuntimeError("Cargo.toml names no revision of oidc-caep-risc; give --library")
    return found.groups()


def fetched(into):
    url, rev = pinned((HERE.parent / "Cargo.toml").read_text(encoding="utf-8"))
    at = into / rev
    if not (at / "scripts" / "configure_agent.py").exists():
        at.mkdir(parents=True, exist_ok=True)
        for command in (["init", "-q"], ["fetch", "-q", "--depth", "1", url, rev], ["checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(["git", "-C", str(at), *command], check=True)
    return at


def configuration(asked, made, base):
    """The assistant's configuration, from the installation's own and what
    `configure_agent.py` wrote about the registration."""
    out = json.loads(json.dumps(asked))

    def scopes(text):
        names = text.split()
        unknown = [name for name in names if name not in made["scopes"]]
        if unknown:
            raise RuntimeError(f"no scope {' '.join(unknown)} was registered")
        return " ".join(made["scopes"][name] for name in names)

    def door(one):
        one["door"] = {"authorizationServer": made["authorizationServer"], "resource": made["resource"], **one.get("door", {})}

    for service in out["services"]:
        door(service)
        service["listScope"] = scopes(service["listScope"])
        for tool in service["tools"].values():
            tool["scope"] = scopes(tool["scope"])
    access = out["model"].get("access")
    if access:
        door(access)
        access["scope"] = scopes(access["scope"])
    return {"oidc": "oidc.json", "approvalsUrl": f"{base}/portal/agent-approvals",
            "delegationsUrl": f"{base}/portal/agent-delegations", **out}


def private(path, text):
    """Written whole or not at all, for its owner's eyes."""
    fresh = path.with_name(path.name + ".new")
    fresh.unlink(missing_ok=True)
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(text)
    fresh.replace(path)


def main():
    parser = argparse.ArgumentParser(description="Register the assistant on a running Iya-STS, and write its configuration.")
    parser.add_argument("--idp", required=True, help="Iya-STS, or one of its realms (https)")
    parser.add_argument("--owner", required=True, help="the person who owns the assistant and it works for")
    parser.add_argument("--out", required=True, help="the directory its configuration is written to")
    parser.add_argument("--agent", default=str(HERE / "payments-assistant.json"), help="what is registered")
    parser.add_argument("--assistant", default=str(HERE / "assistant.json"), help="the assistant's configuration")
    parser.add_argument("--client-id", default="payments-assistant")
    parser.add_argument("--library", help="a checkout of oidc-caep-risc-rust")
    parser.add_argument("--delegate", action="store_true", help="grant the delegation too, for a test person")
    args = parser.parse_args()
    asked = json.loads(Path(args.assistant).read_text(encoding="utf-8"))
    library = Path(args.library) if args.library else fetched(HERE / "generated" / "library")
    out = Path(args.out)
    command = [sys.executable, str(library / "scripts" / "configure_agent.py"), "--idp", args.idp, "--agent", args.agent, "--owner", args.owner,
               "--client-id", args.client_id, "--redirect-uri", asked["publicUrl"].rstrip("/") + "/callback", "--out", str(out)]
    if subprocess.run([*command, *(["--delegate"] if args.delegate else [])]).returncode:
        raise RuntimeError("the registration was not completed")
    made = json.loads((out / "service.json").read_text(encoding="utf-8"))
    private(out / "assistant.json", json.dumps(configuration(asked, made, args.idp.rstrip("/")), indent=2))
    print(f"\nThe assistant's configuration is {out / 'assistant.json'}.")
    key = asked["model"].get("keyFile")
    if key and not (out / key).exists():
        print(f"It needs the model's key in {out / key}, in a file only its user can read.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
