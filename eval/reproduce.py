"""Recreate held-out results and figures from this checkout."""

import argparse
import json
import shutil
from pathlib import Path

from canarypulse import ROOT
from eval.datasets.fetch_public import evaluate
from eval.figures import render
from eval.run_eval import SIGNALS, run


def summary(report):
    combined = report["metrics"]["combined"]
    naive = report["metrics"]["naive"]

    def row(name, rule):
        lo, hi = rule["ci95"]

        def latency(source):
            x = rule["detection_seconds"][source]["median"]
            return "—" if x is None else f"{x:.1f} s"

        return (
            f"| {name} | {rule['hits']}/{rule['total']} ({rule['recall']:.1%}, {lo:.1%}–{hi:.1%}) "
            f"| {rule['false_alerts_per_day']:.2f} | {latency('cloudtrail')} | {latency('decoy')} | {latency('gateway')} |"
        )

    return "\n".join(
        [
            "| Rule | Held-out recall (95% Wilson interval) | False alerts/day | CloudTrail median | Decoy median | Gateway median |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
            row("Combined", combined),
            row("Rate only", naive),
        ]
    )


def report_tables(report, out):
    result = report["metrics"]
    lines = [
        "# Held-out operating results",
        "",
        summary(report),
        "",
        "## Removing one signal",
        "",
        "| Removed signal | Hits | Recall | Lost hits |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name in SIGNALS:
        m = result["without_" + name]
        lines.append(
            f"| {name} | {m['hits']} | {m['recall']:.1%} | {result['combined']['hits'] - m['hits']} |"
        )
    lines += [
        "",
        "## Legitimate jobs that paged",
        "",
        "| Job type | Combined | Rate only |",
        "| --- | ---: | ---: |",
    ]
    for family, count in result["combined"]["false_by_family"].items():
        lines.append(f"| {family} | {count} | {result['naive']['false_by_family'][family]} |")
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    out = (args.out or (ROOT / ".local/quick" if args.quick else ROOT / "eval/results")).resolve()
    report = run(out, args.quick)
    report_tables(report, out)
    if not args.quick:
        original = ROOT / "eval/results/local-model.json"
        if (out / "local-model.json").resolve() != original.resolve():
            shutil.copyfile(original, out / "local-model.json")
        render(out)
        (out / "public.json").write_text(json.dumps(evaluate(), indent=2) + "\n")
        if out == (ROOT / "eval/results").resolve():
            readme = ROOT / "README.md"
            start, end = "<!-- results:start -->", "<!-- results:end -->"
            body = readme.read_text(encoding="utf-8")
            before, tail = body.split(start, 1)
            _, after = tail.split(end, 1)
            readme.write_text(
                before + start + "\n\n" + summary(report) + "\n\n" + end + after, encoding="utf-8"
            )
        if not all(report["gates"].values()):
            raise SystemExit(f"Failed predeclared quality gates: {report['gates']}")
    print(summary(report))


if __name__ == "__main__":
    main()
