"""Tests for check-policy.py over small policies: what it refuses beyond the environment rules."""
import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location("check_policy", pathlib.Path(__file__).with_name("check-policy.py"))
check_policy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_policy)

PIN = "ab" * 32
VARIABLES = {"ENCLAVE_ENGINE_SHA256": "0x" + PIN, check_policy.MEMORY: "4"}
CONTAINERS = [check_policy.WORKLOAD, "sidecar", "pause"]


def container(name):
    rules = []
    if name == check_policy.WORKLOAD:
        rules = [
            {"pattern": f"ENCLAVE_ENGINE_SHA256=0x{PIN}", "strategy": "string"},
            {"pattern": check_policy.MEMORY_PATTERN, "strategy": "re2"},
        ]
    return {"name": name, "env_rules": rules, "exec_processes": [], "allow_stdio_access": False}


def run(containers, settings=("allow_dump_stacks := false", "allow_runtime_logging := false")):
    """The checker's exit code and output for a policy with these containers and settings."""
    with tempfile.TemporaryDirectory() as folder:
        root = pathlib.Path(folder)
        (root / "policy.rego").write_text("\n".join([*settings, "containers := " + json.dumps(containers)]) + "\n")
        declared = [{"name": n, "value": v} for n, v in VARIABLES.items()]
        template = {"resources": [{"properties": {"containers": [
            {"name": check_policy.WORKLOAD, "properties": {"environmentVariables": declared}},
        ]}}]}
        (root / "template.json").write_text(json.dumps(template))
        (root / "engine.sha256").write_text(PIN + "  library\n")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = check_policy.main(str(root / "policy.rego"), str(root / "template.json"), str(root / "engine.sha256"))
    return code, out.getvalue()


class PolicyTest(unittest.TestCase):
    def test_a_closed_policy_passes(self):
        code, out = run([container(n) for n in CONTAINERS])
        self.assertEqual(code, 0, out)

    def test_exec_is_refused_in_every_container(self):
        for name in CONTAINERS:
            containers = [container(n) for n in CONTAINERS]
            next(c for c in containers if c["name"] == name)["exec_processes"] = [{"command": ["/bin/sh"]}]
            code, out = run(containers)
            self.assertEqual(code, 1, name)
            self.assertIn(f"{name}: exec is allowed", out)

    def test_stdio_is_refused_in_every_container(self):
        for name in CONTAINERS:
            containers = [container(n) for n in CONTAINERS]
            next(c for c in containers if c["name"] == name)["allow_stdio_access"] = True
            code, out = run(containers)
            self.assertEqual(code, 1, name)
            self.assertIn(f"{name}: stdio is allowed", out)

    def test_runtime_logging_and_stack_dumps_must_be_off(self):
        closed = {"allow_dump_stacks": "allow_dump_stacks := false", "allow_runtime_logging": "allow_runtime_logging := false"}
        for setting in closed:
            others = [line for name, line in closed.items() if name != setting]
            for settings in ([*others, f"{setting} := true"], others):
                code, out = run([container(n) for n in CONTAINERS], settings)
                self.assertEqual(code, 1, settings)
                self.assertIn(f"{setting} is not false", out)


if __name__ == "__main__":
    unittest.main()
