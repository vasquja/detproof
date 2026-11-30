import os
import tempfile
import unittest

from detproof import cli


class CliTest(unittest.TestCase):
    def test_check_without_a_config_exits_2(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertEqual(cli.main(["check", "--config", os.path.join(empty, "detproof.toml")]), 2)


if __name__ == "__main__":
    unittest.main()
