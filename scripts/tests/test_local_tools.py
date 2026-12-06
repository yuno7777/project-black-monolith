import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from generate_secrets import SECRET_NAMES, generate
from monolith import deploy
from run_local_demo import Runner, check_ports, configure, load_env, wait_health


class LocalToolsTests(unittest.TestCase):
    def test_deploy_profile_target_and_managed_database(self):
        settings = {
            "MCP_SHIELD_INTERNAL_URL": "https://shield.example.test",
            "VECTOR_ANCHOR_INTERNAL_URL": "https://vector.example.test",
            "TRACE_AUDIT_INTERNAL_URL": "https://trace.example.test",
            "DATABASE_URL": "postgresql://runtime@database.example.test/ledger?sslmode=verify-full",
            "DATABASE_ADMIN_URL": "postgresql://migrator@database.example.test/ledger?sslmode=verify-full",
        }
        with patch.dict(os.environ, settings, clear=True), patch("monolith.load_dotenv", return_value={}), patch(
            "monolith.subprocess.run"
        ) as run:
            run.return_value.returncode = 0
            self.assertEqual(deploy("lean", managed=True, check=False), 0)
        command = run.call_args.args[0]
        self.assertIn("monolith-lean-managed", command)
        self.assertTrue(any(arg.endswith("compose.managed-database.yml") for arg in command))
        self.assertEqual(command[-5:], ["up", "-d", "--build", "--wait", "dashboard"])

    def test_deploy_rejects_managed_database_overrides_and_missing_team_admin(self):
        settings = {
            "DATABASE_URL": "postgresql://runtime@database.example.test/ledger?sslmode=verify-full&user=admin",
            "DATABASE_ADMIN_URL": "postgresql://migrator@database.example.test/ledger?sslmode=verify-full",
            "OPERATOR_TOKENS_JSON": "{}",
        }
        with patch.dict(os.environ, settings, clear=True), patch("monolith.load_dotenv", return_value={}), patch(
            "monolith.subprocess.run"
        ) as run:
            self.assertEqual(deploy("standard", managed=True, check=True), 2)
            os.environ["DATABASE_URL"] = "postgresql://%6digrator@database.example.test/ledger?sslmode=verify-full"
            self.assertEqual(deploy("standard", managed=True, check=True), 2)
            self.assertEqual(deploy("team", managed=False, check=True), 2)
            run.assert_not_called()

    def test_secrets_are_unique_and_existing_file_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            generate(path)
            original = path.read_bytes()
            values = load_env(path, {})
            self.assertEqual(len({values[name] for name in SECRET_NAMES}), 8)
            for name in SECRET_NAMES:
                self.assertRegex(values[name], r"^[0-9a-f]{48}$")
            with self.assertRaises(FileExistsError):
                generate(path)
            self.assertEqual(path.read_bytes(), original)
            generate(path, force=True)
            self.assertNotEqual(path.read_bytes(), original)

    def test_dotenv_is_literal_and_environment_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text(
                "\ufeff# comment\nexport A='hello world'\nB=$(touch nope)\nC=x=y\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_env(path, {"A": "override"}),
                {"A": "override", "B": "$(touch nope)", "C": "x=y"},
            )
            path.write_text("broken line\n")
            with self.assertRaises(ValueError):
                load_env(path, {})

    def test_configuration_encodes_password_and_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            generate(path)
            env = load_env(path, {})
            env["MONOLITH_POSTGRES_PASSWORD"] = "a@b:/?#"
            env["MONOLITH_TENANT_ID"] = 'tenant"quoted'
            result = configure(env, [3000, 8001, 8002])
            self.assertIn("a%40b%3A%2F%3F%23", result["DATABASE_ADMIN_URL"])
            self.assertIn('tenant"quoted', json.loads(result["EVENT_INGEST_TOKENS_JSON"]))
            env["DATABASE_ADMIN_URL"] = "postgresql://custom/db"
            self.assertEqual(
                configure(env, [3000, 8001, 8002])["DATABASE_ADMIN_URL"], env["DATABASE_ADMIN_URL"]
            )
            accounts = json.dumps({"finance-reviewer": {"token": "fixture-operator", "role": "analyst", "tenant_id": "pilot"}})
            env["OPERATOR_TOKENS_JSON"] = accounts
            self.assertEqual(configure(env, [3000, 8001, 8002])["OPERATOR_TOKENS_JSON"], accounts)
            del env["MONOLITH_ADMIN_TOKEN"]
            with self.assertRaises(ValueError):
                configure(env, [3000, 8001, 8002])

    def test_occupied_port_is_rejected_without_touching_listener(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with self.assertRaises(RuntimeError):
                check_ports([port])
            self.assertEqual(listener.getsockname()[1], port)
        for ports in ([1234, 1234], [0], [65536]):
            with self.assertRaises(ValueError):
                check_ports(ports)

    @unittest.skipIf(os.name == "nt", "POSIX listener reuse behavior")
    def test_recently_stopped_service_port_can_be_reused(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=2) as peer:
                connection, _ = listener.accept()
                connection.close()
                self.assertEqual(peer.recv(1), b"")
        check_ports([port])

    def test_process_failure_is_reported_and_log_preserved(self):
        with tempfile.TemporaryDirectory(prefix="monolith space ") as directory:
            runner = Runner(Path(directory))
            try:
                with self.assertRaises(RuntimeError):
                    runner.run(
                        "failure",
                        [sys.executable, "-c", "print('diagnostic'); raise SystemExit(7)"],
                        Path(directory),
                        dict(os.environ),
                    )
                self.assertIn("diagnostic", (Path(directory) / "failure.log").read_text())
            finally:
                runner.close()

    def test_a_step_that_runs_out_of_time_names_the_step(self):
        """A demo that died in the baseline capture has to say so.

        The subprocess exception reports the command and the seconds and
        nothing else, so which step ran out of time was a guess -- and
        the real-models job failed for a while with a message that read
        like a timeout anywhere in the demo.
        """
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            try:
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    runner.run(
                        "baseline",
                        [sys.executable, "-c", "import time; time.sleep(30)"],
                        Path(directory),
                        dict(os.environ),
                        timeout=2,
                    )
                self.assertIn("baseline", str(caught.exception))
                self.assertIn("2 seconds", str(caught.exception))
                self.assertIn("baseline.log", str(caught.exception))
            finally:
                runner.close()

    def test_cleanup_stops_child_and_preserves_unrelated_process(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            child = runner.start(
                "service",
                [sys.executable, "-c", "import time; time.sleep(60)"],
                Path(directory),
                dict(os.environ),
            )
            try:
                runner.close()
                self.assertIsNotNone(child.poll())
                self.assertIsNone(unrelated.poll())
            finally:
                unrelated.terminate()
                unrelated.wait(timeout=5)

    def test_cleanup_stops_spawned_descendant(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            # The port is published with a rename, not a write: the file has
            # to appear already carrying its content. A plain write creates
            # the file first and fills it afterwards, and a reader that sees
            # the name can still read an empty file — which is how this test
            # failed at random, on a machine with something else running.
            listener_code = (
                "import os,socket,time,pathlib; "
                "s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); "
                "pathlib.Path('ready.tmp').write_text(str(s.getsockname()[1])); "
                "os.replace('ready.tmp','ready'); time.sleep(60)"
            )
            parent_code = (
                "import subprocess,sys; "
                f"p=subprocess.Popen([sys.executable,'-c',{listener_code!r}]); p.wait()"
            )
            runner = Runner(state)
            runner.start("parent", [sys.executable, "-c", parent_code], state, dict(os.environ))
            try:
                deadline = time.monotonic() + 10
                while not (state / "ready").exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue((state / "ready").exists(), "descendant did not start")
                port = int((state / "ready").read_text(encoding="utf-8"))
                runner.close()
                with socket.socket() as sock:
                    self.assertNotEqual(sock.connect_ex(("127.0.0.1", port)), 0)
            finally:
                runner.close()

    def test_health_check_fails_immediately_for_dead_child(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            child = runner.start(
                "dead", [sys.executable, "-c", "pass"], Path(directory), dict(os.environ)
            )
            child.wait(timeout=5)
            try:
                with self.assertRaises(RuntimeError):
                    wait_health("http://127.0.0.1:1/health", child)
            finally:
                runner.close()

    def test_timeout_cleanup_stops_running_child(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    runner.run(
                        "slow",
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        Path(directory),
                        dict(os.environ),
                        timeout=0.1,
                    )
            finally:
                runner.close()
            self.assertIsNotNone(runner.children[0].poll())


if __name__ == "__main__":
    unittest.main()


class PlatformBundleTests(unittest.TestCase):
    def test_platform_installers_do_not_require_cargo(self):
        root = Path(__file__).resolve().parents[2]
        shell = (root / "packaging/install.sh").read_text(encoding="utf-8")
        powershell = (root / "packaging/install.ps1").read_text(encoding="utf-8")
        self.assertNotIn("cargo", shell.casefold())
        self.assertNotIn("cargo", powershell.casefold())
        self.assertIn("--skip-build", shell)
        self.assertIn("--skip-build", powershell)
