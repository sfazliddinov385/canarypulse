"""Recreate held-out results and figures from this checkout."""

import argparse
import json
import shutil
from pathlib import Path

from canarypulse import ROOT
from eval.datasets.fetch_public import evaluate
from eval.figures import render
from eval.run_eval import SIGNALS, run


def pct(cell):
    if not cell or not cell["total"]:
        return "—"
    lo, hi = cell["ci95"]
    return f"{cell['hits']}/{cell['total']} ({cell['recall']:.1%}, {lo:.1%}–{hi:.1%})"


def summary(report):
    found = report["incidents"]

    def row(name, rule):
        timing = report["metrics"][rule]["detection_seconds"]

        def latency(source):
            x = timing[source]["median"]
            return "—" if x is None else f"{x:.0f} s"

        return (
            f"| {name} | {pct(found['machine_pace'][rule])} | {pct(found['all'][rule])} "
            f"| {report['metrics'][rule]['false_alerts_per_day']:.2f} "
            f"| {latency('cloudtrail')} | {latency('gateway')} | {latency('decoy')} |"
        )

    return "\n".join(
        [
            "| Rule | Machine-pace incidents found (95% Wilson interval) | All incidents found "
            "| False pages/day | CloudTrail median | Gateway median | Decoy median |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: |",
            row("Combined", "combined"),
            row("Rate only (tuned)", "naive"),
            row("Rate only (55/min reference)", "naive_reference"),
        ]
    )


def readme_block(report):
    """The plain-language results table and note that sit at the top of the README."""
    found = report["incidents"]

    def cell(c):
        return f"{c['hits']} of {c['total']} ({c['recall']:.0%})"

    def wait(rule, source):
        x = report["metrics"][rule]["detection_seconds"][source]["median"]
        if x is None:
            return "n/a"
        return f"{x / 60:.0f} min" if x >= 90 else f"{x:.0f} s"

    rows = [
        ("CanaryPulse (all rules together)", "combined"),
        ("Simple rate limit, best setting", "naive"),
        ("Simple rate limit, 55 calls a minute", "naive_reference"),
    ]
    table = [
        "| Method | Fast attacks caught | Slow attacks caught | All attacks caught "
        "| False alarms per day |",
        "| --- | --- | --- | --- | ---: |",
    ]
    for name, rule in rows:
        table.append(
            f"| {name} | {cell(found['machine_pace'][rule])} | {cell(found['slow_pace'][rule])} "
            f"| {cell(found['all'][rule])} | {report['metrics'][rule]['false_alerts_per_day']:.1f} |"
        )
    note = (
        f"These numbers come from a test on {report['events'] / 1e6:.1f} million made-up log events "
        f"across 20 pretend cloud accounts, 30 days each. The rules were tuned on 10 accounts and "
        f"scored on 10 others that were never used for tuning, which held "
        f"{report['held_incidents']} planted attacks and {report['held_benign_sessions']:,} normal "
        f"sessions. A fast attack leaves 2 seconds or less between actions, or copies the timing "
        f"AWS published for a real case. A slow attack waits a minute or more between actions. "
        f"False alarms per day assumes the daily workload of a small company. "
        f"For attacks seen in CloudTrail, the typical time to an alert is "
        f"{wait('combined', 'cloudtrail')}, most of which is AWS delivering its logs."
    )
    return "\n".join(table) + "\n\n" + note


def report_tables(report, out):
    result = report["metrics"]
    found = report["incidents"]
    lines = [
        "# Held-out operating results",
        "",
        "Recall counts injected incidents, each once. False pages per day apply the declared "
        "daily session mix in eval/benign/archetypes.py to each job type's measured page rate.",
        "",
        summary(report),
        "",
        "## Recall by pace",
        "",
        "| Gap between actions | Incidents found |",
        "| --- | --- |",
    ]
    order = sorted(
        found["by_pace"], key=lambda k: (k != "published", float(k) if k != "published" else 0)
    )
    for pace in order:
        label = "MadPot profile" if pace == "published" else f"{pace} s"
        lines.append(f"| {label} | {pct(found['by_pace'][pace])} |")
    lines += [
        "",
        "## Recall by entry and by visible giveaways",
        "",
        "| Slice | Incidents found |",
        "| --- | --- |",
    ]
    for entry, cell in found["by_entry"].items():
        lines.append(f"| Entry: {entry} | {pct(cell)} |")
    lines.append(f"| No self-label and no bait touched | {pct(found['no_label_no_bait'])} |")
    lines.append(
        f"| Machine pace, no self-label, no bait touched | {pct(found['machine_no_label_no_bait'])} |"
    )
    for flag, cell in found["by_adaptive"].items():
        lines.append(f"| Retries after a denial: {flag} | {pct(cell)} |")
    for flag, cell in found["by_inside"].items():
        lines.append(f"| Runs from inside the victim's own network: {flag} | {pct(cell)} |")
    lines.append(f"| Medium pace (5 to 15 s) | {pct(found['medium_pace']['combined'])} |")
    lines.append(f"| Slow pace (60 s or more) | {pct(found['slow_pace']['combined'])} |")
    lines += [
        "",
        f"{found['labelled']} of {report['held_incidents']} incidents carried a self-label and "
        f"{found['bait_touched']} touched registered bait.",
        "",
        "## Removing one signal",
        "",
        "| Removed signal | Incidents found | Lost |",
        "| --- | ---: | ---: |",
    ]
    base = found["all"]["combined"]["hits"]
    for name in SIGNALS:
        cell = found["all"]["without_" + name]
        lines.append(f"| {name} | {cell['hits']} | {base - cell['hits']} |")
    cell = found["all"]["session_only"]
    lines.append(f"| the 24-hour view | {cell['hits']} | {base - cell['hits']} |")
    lines += [
        "",
        "## Legitimate jobs that paged",
        "",
        "| Job type | Sessions/day in the mix | Paged | Lower-severity lead only | Rate rule (tuned) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    from eval.run_eval import MIX

    for family, count in result["combined"]["false_by_family"].items():
        n = result["combined"]["benign_sessions_by_family"][family]
        leads = result["any_severity"]["false_by_family"][family] - count
        lines.append(
            f"| {family} | {MIX[family]:g} | {count}/{n} | {leads}/{n} "
            f"| {result['naive']['false_by_family'][family]}/{n} |"
        )
    lines += [
        "",
        "## Individual detectors",
        "",
        "| Detector | Incidents with the signal | False signals/day |",
        "| --- | --- | ---: |",
    ]
    for name in SIGNALS:
        lines.append(
            f"| {name} | {pct(found['all'][name])} | {result[name]['false_alerts_per_day']:.2f} |"
        )
    lines += [
        "",
        "A single signal is a hunting lead. Only a registered canary or two agreeing signals page.",
        "",
        "## Detection and response",
        "",
        "| Sensor | Detected sessions | Median detection | P95 detection |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name, values in result["combined"]["detection_seconds"].items():
        lines.append(f"| {name} | {values['n']} | {values['median']} s | {values['p95']} s |")
    from statistics import median

    records = json.loads((out / "held-incidents.json").read_text())
    lines += [
        "",
        "| Incident outcome | Incidents | Median actions before containment or censoring |",
        "| --- | ---: | ---: |",
    ]
    for status, n in report["response_status"].items():
        values = [
            r["actions_before_containment"] for r in records if r["response_status"] == status
        ]
        lines.append(f"| {status} | {n} | {median(values):g} |")
    lines += [
        "",
        "An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.",
    ]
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
        from canarypulse.detect.engine import config

        settings = config()
        if any(settings[key] != value for key, value in report["selected"].items()):
            raise ValueError(
                "Runtime thresholds differ from the tuning winner. Compare evaluation.json with detections/thresholds.yml."
            )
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
                before + start + "\n\n" + readme_block(report) + "\n\n" + end + after,
                encoding="utf-8",
            )
        if not all(report["gates"].values()):
            raise SystemExit(f"Failed predeclared quality gates: {report['gates']}")
    print(summary(report))


if __name__ == "__main__":
    main()
