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


def check(config, out=print, base_ref=None, reports=None):
    """Run each gate that is on. Exit code 0: each gate passes; 1: a gate fails;
    2: the project cannot be loaded. With `base_ref`, also print the waivers, the
    budgets, the proof of each rule (the sufficiency ratchet), the changes of each
    rule that no test proves (the change proof) and the benign scores
    that differ from that ref of git (2 when git
    cannot read the ref).
    `reports` maps a format (json, junit, sarif) to the file to write it to."""
    from . import project as project_module
    from . import report
    project = _load(config)
    if project is None:
        return 2
    failed, results, snapshot, sufficient, corpus = [], [], None, None, ()
    rel = project.relative
    config_file = rel(project.config_path)
    if project.orphans:
        for path in project.orphans:
            out(f"ERROR {rel(path)}: a sidecar with no rule file beside it")
            results.append(report.result("project", rel(path), [
                ("orphan", "a sidecar with no rule file beside it")]))
        failed.append("project")
    if "cases" in project.gates:
        from .gates import cases
        out(f"== cases ({len(project.rules)} rule file(s))")
        found = {}
        if cases.run([rule.path for rule in project.rules], out=out, name=rel, collect=found):
            failed.append("cases")
        results += [report.result("cases", rel(path), problems or (), skip=problems is None)
                    for path, problems in found.items()]
    if "sufficiency" in project.gates:
        from .gates import sufficiency
        out(f"== sufficiency ({len(project.rules)} rule file(s))")
        surface = sufficiency.SURFACE_FIELDS | set(project.surface_fields)
        code, found = sufficiency.run([(rule.path, rule.proof) for rule in project.rules],
                                      surface=surface, out=out, name=rel, root=project.root,
                                      names=project.emulation_names,
                                      constants=project.environment_constants)
        if code:
            failed.append("sufficiency")
        results += [report.result("sufficiency", r.name, r.failures, r.warnings) for r in found]
        sufficient = found
    if "evidence" in project.gates:
        from .gates import evidence, sufficiency
        named = [rule for rule in project.rules if (rule.proof or {}).get("evidence")]
        out(f"== evidence ({len(named)} of {len(project.rules)} rule file(s) name evidence)")
        surface = sufficiency.SURFACE_FIELDS | set(project.surface_fields)
        code, found = evidence.run([(rule.path, rule.proof) for rule in project.rules],
                                   surface=surface, out=out, name=rel, root=project.root)
        if code:
            failed.append("evidence")
        for path, entries in found.items():
            problems = [(check, f"[{e.attack} / {e.benign}] {message}")
                        for e in entries for check, message in e.failures]
            results.append(report.result("evidence", rel(path), problems, skip=not entries))
    if "benign" in project.gates:
        from .gates import benign
        out(f"== benign ({len(project.rules)} rule file(s))")
        try:
            slices = benign.load_corpus(project.benign_corpus, rel)
        except benign.CorpusError as e:
            out(f"ERROR {e}")
            failed.append("benign")
            results.append(report.result("benign", config_file, [("corpus", str(e))]))
        else:
            corpus = slices
            code, found = benign.run([(rule.path, rule.proof) for rule in project.rules], slices,
                                     out=out, name=rel)
            if code:
                failed.append("benign")
            results += [report.result("benign", s.name, s.failures, s.warnings) for s in found]
            if project.benign_scores:
                from . import scores
                snapshot = scores.snapshot(found, slices)
                problem = _stale(project, scores, snapshot, out)
                if problem:
                    results.append(report.result("benign", rel(project.benign_scores),
                                                 [("snapshot", problem)]))
                    if "benign" not in failed:
                        failed.append("benign")
    if "regex_lint" in project.gates:
        from .gates import regex_lint
        out(f"== regex_lint ({len(project.rules)} rule file(s))")
        code, found = regex_lint.run([rule.path for rule in project.rules],
                                     require_re2=project.require_re2, out=out, name=rel)
        if code:
            failed.append("regex_lint")
        if code and not found:
            results.append(report.result("regex_lint", config_file, [
                ("re2", "the config sets `require_re2`, and the re2 module is missing")]))
        results += [report.result("regex_lint", rel(path), problems)
                    for path, (_, problems) in found.items()]
    if "variants" in project.gates:
        from .gates import variants
        out(f"== variants ({len(project.rules)} rule file(s))")
        code, found, faults = variants.run([(rule.path, rule.proof) for rule in project.rules],
                                           out=out, name=rel, root=project.root,
                                           require_re2=project.require_re2)
        if code:
            failed.append("variants")
        if faults:
            results.append(report.result("variants", config_file, faults))
        results += [report.result("variants", r.name, r.failures, r.warnings) for r in found]
    if "null_safety" in project.gates:
        from .gates import null_safety
        out(f"== null_safety ({len(project.rules)} rule file(s))")
        code, found = null_safety.run([(rule.path, rule.proof) for rule in project.rules],
                                      out=out, name=rel, root=project.root,
                                      untested=project.null_safety_untested == "list")
        if code:
            failed.append("null_safety")
        results += [report.result("null_safety", r.name, r.failures, r.warnings) for r in found]
    if base_ref:
        from . import waivers
        try:
            waivers.report(project, base_ref, out=out)
        except waivers.BaseError as e:
            print(f"ERROR {e}", file=sys.stderr)
            return 2
        from . import mutants, ratchet
        try:
            with ratchet.base_project(project, base_ref) as (base, note):
                less = ratchet.report(project, base_ref, sufficient, base, note, out=out,
                                      enforce=project.sufficiency_ratchet == "fail") \
                    if sufficient is not None else []
                unproven = mutants.report(project, base_ref, base, note, slices=corpus,
                                          out=out, enforce=project.change_proof == "fail")
        except waivers.BaseError as e:
            print(f"ERROR {e}", file=sys.stderr)
            return 2
        results += [report.result("sufficiency", rule, [("ratchet", message)])
                    for rule, message in less]
        if less and "sufficiency" not in failed:
            failed.append("sufficiency")
        results += [report.result("change_proof", rule, [("change", message)])
                    for rule, message in unproven]
        if unproven:
            failed.append("change_proof")
        if snapshot is not None:
            accepted = {path[:-len(".proof.yml")] + ".yml"
                        for _, path, _, _ in waivers.budget_changes(project, base_ref)}
            noisier = scores.report(project, base_ref, snapshot, out=out, accepted=accepted,
                                    enforce=project.benign_noisier == "fail")
            results += [report.result("benign", rule, [("noisier", message)])
                        for rule, message in noisier]
            if noisier and "benign" not in failed:
                failed.append("benign")
    off = [g for g in project_module.GATES if g not in project.gates]
    if off:
        out("Gates not run: " + ", ".join(
            g + ("" if g in project_module.IMPLEMENTED else " (not in this version)")
            + (" (the config names no benign_corpus)"
               if g == "benign" and not project.benign_corpus else "")
            for g in off))
    if reports:
        doc = report.document(results, list(project.gates), failed, off)
        texts = {"json": lambda: report.to_json(doc), "junit": lambda: report.to_junit(doc),
                 "sarif": lambda: report.to_sarif(doc, report.repository_prefix(project.root))}
        for kind, path in reports.items():
            try:
                report.write(path, texts[kind]())
            except OSError as e:
                print(f"ERROR the {kind} report cannot be written: {e}", file=sys.stderr)
                return 2
    if failed:
        out("FAILED: " + ", ".join(failed))
        return 1
    out("PASSED: " + (", ".join(project.gates) or "no gate is on"))
    return 0


def _stale(project, scores, snapshot, out):
    """Compare the committed snapshot with the scores of this run and print the
    outcome. Returns the problem as text, or None when the snapshot is current."""
    name = project.relative(project.benign_scores)
    fix = "Run `detproof scores --write` and commit the file"
    try:
        committed = scores.load(project.benign_scores)
    except ValueError as e:
        problem = f"the benign score snapshot is {e}. {fix}"
        out(f"FAIL  {name}: {problem}")
        return problem
    if committed is None:
        problem = f"the benign score snapshot does not exist. {fix}"
        out(f"FAIL  {name}: {problem}")
        return problem
    differ = scores.differences(committed, snapshot)
    if scores.dumps(committed) == scores.dumps(snapshot):
        out(f"PASS  {name}: the benign score snapshot is current")
        return None
    problem = (f"the benign score snapshot is stale: it does not match the rules and the "
               f"corpus as they are. {fix}, so that the change shows in review")
    out(f"FAIL  {name}: {problem}")
    for line in differ[:20]:
        out("        " + line)
    if len(differ) > 20:
        out(f"        ... and {len(differ) - 20} more")
    return problem + (": " + "; ".join(differ[:5]) if differ else "")


def write_scores(config, write=False, out=print):
    """Score each rule on the benign corpus. Print the snapshot, or with `write`
    put it in the `benign_scores` file. Exit code 2 when that cannot be done."""
    from . import scores
    from .gates import benign
    project = _load(config)
    if project is None:
        return 2
    if not project.benign_scores:
        print("ERROR the config names no `benign_scores` file (and `benign_corpus` folder)",
              file=sys.stderr)
        return 2
    try:
        slices = benign.load_corpus(project.benign_corpus, project.relative)
    except benign.CorpusError as e:
        print(f"ERROR {e}", file=sys.stderr)
        return 2
    _, found = benign.run([(rule.path, rule.proof) for rule in project.rules], slices,
                          out=lambda line: None, name=project.relative)
    text = scores.dumps(scores.snapshot(found, slices))
    if not write:
        out(text.rstrip("\n"))
        return 0
    with open(project.benign_scores, "w", encoding="utf-8") as fh:
        fh.write(text)
    out(f"Wrote {project.relative(project.benign_scores)}: {len(found)} rule(s) on "
        f"{len(slices)} slice(s).")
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
                            ("scores", "score each rule on the benign corpus and print the "
                                       "snapshot (--write: put it in the `benign_scores` "
                                       "file)"),
                            ("paths", "print each file the gates read, relative to the config "
                                      "file (for CI path filters)")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--config", default="detproof.toml",
                             help="path to the project config (default: detproof.toml)")
    sub.choices["scores"].add_argument(
        "--write", action="store_true",
        help="write the snapshot to the `benign_scores` file of the config")
    sub.choices["check"].add_argument(
        "--base-ref", metavar="REF",
        help="also print each waiver and budget that was added or changed, and each rule "
             "whose benign score moved, compared with this ref of git (for a pull request: "
             "its base branch, for example origin/main)")
    for kind, what in (("json", "JSON"), ("junit", "JUnit XML"), ("sarif", "SARIF 2.1.0")):
        sub.choices["check"].add_argument(
            f"--report-{kind}", metavar="FILE",
            help=f"also write the results as {what} to this file")
    cases = sub.add_parser("cases", help="run the test cases beside the given rule files "
                                         "(<stem>.cases.jsonl), without a project config")
    cases.add_argument("rules", nargs="+", metavar="RULE.yml", help="rule files")
    cases.add_argument("--explain", action="store_true", help="print every case's block table")
    cases.add_argument("--atoms", action="store_true",
                       help="list each rule's condition atoms (for `breaks`) and exit")
    probes = sub.add_parser("probes", help="print the golden probes: small rules and records "
                                           "that show how detproof evaluates a rule, by "
                                           "default and under each variant")
    group = probes.add_mutually_exclusive_group()
    group.add_argument("--check-doc", metavar="FILE",
                       help="check that the probe table of this Markdown file is current, and "
                            "that its text names each probe")
    group.add_argument("--write-doc", metavar="FILE",
                       help="write the probe table between the marker lines of this file")
    args = parser.parse_args(argv)
    if args.command == "probes":
        from .gates import variants
        if args.check_doc:
            return variants.print_doc_check(args.check_doc)
        if args.write_doc:
            return variants.write_doc(args.write_doc)
        return variants.print_probes()
    if args.command == "check":
        reports = {kind: getattr(args, f"report_{kind}") for kind in ("json", "junit", "sarif")
                   if getattr(args, f"report_{kind}")}
        return check(args.config, base_ref=args.base_ref, reports=reports)
    if args.command == "scores":
        return write_scores(args.config, write=args.write)
    if args.command == "paths":
        return paths(args.config)
    from .gates import cases as gate
    return gate.atoms(args.rules) if args.atoms else gate.run(args.rules, args.explain)


if __name__ == "__main__":
    sys.exit(main())
