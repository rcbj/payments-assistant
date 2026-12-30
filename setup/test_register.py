# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
"""The configuration that comes of a registration.

    python3 -m unittest discover -s setup -p 'test_*.py'
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import register  # noqa: E402

ASKED = json.loads((HERE / "assistant.json").read_text(encoding="utf-8"))
AGENT = json.loads((HERE / "payments-assistant.json").read_text(encoding="utf-8"))
RESOURCE = AGENT["service"]["resource"]
MADE = {"authorizationServer": "https://sts.example/payroll-as", "resource": RESOURCE,
        "scopes": {one: RESOURCE + one for one in AGENT["service"]["scopes"]}}


class Configuration(unittest.TestCase):
    def test_tokens_are_for_what_was_registered(self):
        out = register.configuration(ASKED, MADE, "https://sts.example/realm/r1")
        service = out["services"][0]
        self.assertEqual(service["door"], {"authorizationServer": "https://sts.example/payroll-as", "resource": RESOURCE})
        self.assertEqual(service["listScope"], RESOURCE + "payroll.read")
        self.assertEqual(service["tools"]["payroll-pay"], {"scope": RESOURCE + "payroll.pay", "approval": "payroll.pay"})
        self.assertEqual(out["approvalsUrl"], "https://sts.example/realm/r1/portal/agent-approvals")
        self.assertEqual(ASKED["services"][0]["listScope"], "payroll.read")

    def test_what_the_gateway_wants_is_kept_and_the_model_gets_a_door(self):
        asked = json.loads(json.dumps(ASKED))
        asked["services"][0]["door"] = {"scheme": "Bearer"}
        asked["model"] = {"api": "chat-completions", "url": "https://gateway.example.com/v1", "name": "small", "access": {"scope": "payroll.read"}}
        out = register.configuration(asked, MADE, "https://sts.example")
        self.assertEqual(out["services"][0]["door"]["scheme"], "Bearer")
        self.assertEqual(out["model"]["access"]["door"]["resource"], RESOURCE)

    def test_a_scope_nobody_registered_is_refused(self):
        asked = json.loads(json.dumps(ASKED))
        asked["services"][0]["listScope"] = "payroll.write"
        with self.assertRaisesRegex(RuntimeError, "payroll.write"):
            register.configuration(asked, MADE, "https://sts.example")

    def test_the_two_files_name_the_same_operations(self):
        for tool in ASKED["services"][0]["tools"].values():
            self.assertIn(tool["scope"], AGENT["service"]["scopes"])
            if tool.get("approval"):
                self.assertEqual(AGENT["operations"][tool["approval"]]["class"], "consequential")

    def test_the_library_is_the_one_the_program_is_built_with(self):
        url, rev = register.pinned((HERE.parent / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertTrue(url.endswith("/oidc-caep-risc-rust"))
        self.assertEqual(len(rev), 40)
        with self.assertRaises(RuntimeError):
            register.pinned('oidc-caep-risc = "0.5"')

    def test_what_is_written_is_its_owners_alone(self):
        with tempfile.TemporaryDirectory() as at:
            file = Path(at) / "assistant.json"
            file.write_text("old")
            register.private(file, "new")
            self.assertEqual((file.read_text(), file.stat().st_mode & 0o777), ("new", 0o600))


if __name__ == "__main__":
    unittest.main()
