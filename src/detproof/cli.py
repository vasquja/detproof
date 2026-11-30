"""Command-line entry point."""

import argparse
import sys

from . import __version__


def main(argv=None):
    parser = argparse.ArgumentParser(prog="detproof", description="Prove Sigma detections in CI.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("check", "run the enabled gates"),
                            ("paths", "print the paths each gate depends on"),
                            ("explain", "print a rule's condition atoms")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--config", default="detproof.toml", help="path to the project config")
    args = parser.parse_args(argv)
    print(f"detproof {args.command}: not implemented yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
