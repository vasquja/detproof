"""Command-line entry point."""

import argparse
import sys

from . import __version__


def main(argv=None):
    parser = argparse.ArgumentParser(prog="detproof", description="Prove Sigma detections in CI.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    cases = sub.add_parser("cases", help="run the test cases beside each rule file "
                                         "(<stem>.cases.jsonl)")
    cases.add_argument("rules", nargs="+", metavar="RULE.yml", help="rule files")
    cases.add_argument("--explain", action="store_true", help="print every case's block table")
    cases.add_argument("--atoms", action="store_true",
                       help="list each rule's condition atoms (for `breaks`) and exit")
    for name, help_text in (("check", "run the enabled gates"),
                            ("paths", "print the paths each gate depends on"),
                            ("explain", "print a rule's condition atoms")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--config", default="detproof.toml", help="path to the project config")
    args = parser.parse_args(argv)
    if args.command == "cases":
        from .gates import cases as gate
        return gate.atoms(args.rules) if args.atoms else gate.run(args.rules, args.explain)
    print(f"detproof {args.command}: not implemented yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
