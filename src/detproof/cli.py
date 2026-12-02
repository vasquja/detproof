"""Command-line entry point."""

import argparse
import sys

from . import __version__


def _load(config):
    from . import project
    try:
        return project.load(config)
    except project.ProjectError as e:
        print(f"ERROR {e}", file=sys.stderr)
        return None


def check(config, out=print, base_ref=None):
    """Run each gate that is on. Exit code 0: each gate passes; 1: a gate fails;
    2: the project cannot be loaded. With `base_ref`, also print the waivers and budgets that
    differ from that ref of git (2 when git cannot read the ref)."""
    from . import project as project_module
    project = _load(config)
    if project is None:
        return 2
    failed = []
    if project.orphans:
        for path in project.orphans:
            out(f"ERROR {project.relative(path)}: a sidecar with no rule file beside it")
        failed.append("project")
    if "cases" in project.gates:
        from .gates import cases
        out(f"== cases ({len(project.rules)} rule file(s))")
        if cases.run([rule.path for rule in project.rules], out=out, name=project.relative):
            failed.append("cases")
    if "sufficiency" in project.gates:
        from .gates import sufficiency
        out(f"== sufficiency ({len(project.rules)} rule file(s))")
        surface = sufficiency.SURFACE_FIELDS | set(project.surface_fields)
        code, _ = sufficiency.run([(rule.path, rule.proof) for rule in project.rules],
                                  surface=surface, out=out, name=project.relative,
                                  root=project.root)
        if code:
            failed.append("sufficiency")
    if "evidence" in project.gates:
        from .gates import evidence, sufficiency
        named = [rule for rule in project.rules if (rule.proof or {}).get("evidence")]
        out(f"== evidence ({len(named)} of {len(project.rules)} rule file(s) name evidence)")
        surface = sufficiency.SURFACE_FIELDS | set(project.surface_fields)
        code, _ = evidence.run([(rule.path, rule.proof) for rule in project.rules],
                               surface=surface, out=out, name=project.relative,
                               root=project.root)
        if code:
            failed.append("evidence")
    if "benign" in project.gates:
        from .gates import benign
        out(f"== benign ({len(project.rules)} rule file(s))")
        try:
            slices = benign.load_corpus(project.benign_corpus, project.relative)
        except benign.CorpusError as e:
            out(f"ERROR {e}")
            failed.append("benign")
        else:
            code, _ = benign.run([(rule.path, rule.proof) for rule in project.rules], slices,
                                 out=out, name=project.relative)
            if code:
                failed.append("benign")
    if "regex_lint" in project.gates:
        from .gates import regex_lint
        out(f"== regex_lint ({len(project.rules)} rule file(s))")
        code, _ = regex_lint.run([rule.path for rule in project.rules],
                                 require_re2=project.require_re2, out=out,
                                 name=project.relative)
        if code:
            failed.append("regex_lint")
    if base_ref:
        from . import waivers
        try:
            waivers.report(project, base_ref, out=out)
        except waivers.BaseError as e:
            print(f"ERROR {e}", file=sys.stderr)
            return 2
    off = [g for g in project_module.GATES if g not in project.gates]
    if off:
        out("Gates not run: " + ", ".join(
            g + ("" if g in project_module.IMPLEMENTED else " (not in this version)")
            + (" (the config names no benign_corpus)"
               if g == "benign" and not project.benign_corpus else "")
            for g in off))
    if failed:
        out("FAILED: " + ", ".join(failed))
        return 1
    out("PASSED: " + (", ".join(project.gates) or "no gate is on"))
    return 0


def paths(config, out=print):
    """Print each file the gates read, relative to the config file."""
    project = _load(config)
    if project is None:
        return 2
    for path in project.paths():
        out(path)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="detproof", description="Prove Sigma detections in CI.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("check", "run each gate that is on in the project config"),
                            ("paths", "print each file the gates read, relative to the config "
                                      "file (for CI path filters)")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--config", default="detproof.toml",
                             help="path to the project config (default: detproof.toml)")
    sub.choices["check"].add_argument(
        "--base-ref", metavar="REF",
        help="also print each waiver and budget that was added or changed compared with this "
             "ref of git (for a pull request: its base branch, for example origin/main)")
    cases = sub.add_parser("cases", help="run the test cases beside the given rule files "
                                         "(<stem>.cases.jsonl), without a project config")
    cases.add_argument("rules", nargs="+", metavar="RULE.yml", help="rule files")
    cases.add_argument("--explain", action="store_true", help="print every case's block table")
    cases.add_argument("--atoms", action="store_true",
                       help="list each rule's condition atoms (for `breaks`) and exit")
    args = parser.parse_args(argv)
    if args.command == "check":
        return check(args.config, base_ref=args.base_ref)
    if args.command == "paths":
        return paths(args.config)
    from .gates import cases as gate
    return gate.atoms(args.rules) if args.atoms else gate.run(args.rules, args.explain)


if __name__ == "__main__":
    sys.exit(main())
