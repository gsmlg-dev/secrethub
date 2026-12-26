import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class HostKeyringWrappersTest(unittest.TestCase):
    def test_quoted_install_paths_preserve_arguments_and_stdin(self):
        with tempfile.TemporaryDirectory(prefix="sh-wrappers-") as directory:
            artifacts = Path(directory) / "owner's host tools"
            artifacts.mkdir()
            cli = artifacts / "cli"
            launcher = artifacts / "launcher"
            binary_dir = artifacts / "bin"
            stub = (
                "#!" + sys.executable + "\n"
                "import json, os, sys\n"
                "print(json.dumps({'args': sys.argv[1:], 'input': sys.stdin.read(), "
                "'cli': os.environ.get('SECRETHUB_CLI')}))\n"
            )
            for artifact in (cli, launcher):
                artifact.write_text(stub)
                artifact.chmod(0o755)

            subprocess.run(
                ["sh", str(ROOT / "scripts/host-keyring/install-wrappers.sh"),
                 str(cli), str(launcher), str(binary_dir)],
                check=True, capture_output=True, text=True,
            )

            payload = "input with quotes ' and unicode é\n"
            environment = dict(os.environ)
            environment.pop("SECRETHUB_CLI", None)
            for name, arguments, expected, cli_environment in [
                ("secrethub", ["version"], ["version"], None),
                ("git-credential-secrethub", ["get"], ["__git-credential", "get"], None),
                ("docker-credential-secrethub", ["get"], ["__docker-credential", "get"], None),
                ("secrethub", ["exec", "--", "a command", "arg's value"],
                 ["--", "a command", "arg's value"], str(cli)),
                ("secrethub-exec", ["--", "a command", "arg's value"],
                 ["--", "a command", "arg's value"], str(cli)),
            ]:
                with self.subTest(name=name, arguments=arguments):
                    result = subprocess.run(
                        [str(binary_dir / name), *arguments], input=payload,
                        check=True, capture_output=True, text=True, env=environment,
                    )
                    self.assertEqual(json.loads(result.stdout), {
                        "args": expected, "input": payload, "cli": cli_environment,
                    })


if __name__ == "__main__":
    unittest.main()
