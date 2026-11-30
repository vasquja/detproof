import unittest

from detproof import cli


class CliTest(unittest.TestCase):
    def test_unimplemented_command_exits_2(self):
        self.assertEqual(cli.main(["check"]), 2)


if __name__ == "__main__":
    unittest.main()
