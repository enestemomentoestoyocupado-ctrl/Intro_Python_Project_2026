#!/usr/bin/env python3
"""Summarize the test runs and make comparison charts."""

import math
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


ROOT = Path(__file__).resolve().parent
RESULTS_DIR = ROOT / "results"
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
LAZY_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LAZY_SCORE = 9.8


def read_results(path):
    """Read one scored results file and check its tasks."""
    data = pd.read_json(path, lines=True)
    needed = {"id", "split", "gap", "valid", "exact", "gold_vector", "gold_score"}
    needed.update(METRICS)
    missing = needed - set(data.columns)
    if missing:
        raise ValueError(f"{path} is missing columns: {', '.join(sorted(missing))}")
    if len(data) != 80:
        raise ValueError(f"{path} should have 80 tasks, found {len(data)}")
    if data["id"].duplicated().any():
        raise ValueError(f"{path} has duplicate task ids")
    if not data["split"].eq("test").all():
        raise ValueError(f"{path} contains tasks outside the test split")
    return data


def vector_metrics(vector):
    """Get metric values from a CVSS vector."""
    return {
        part.split(":", 1)[0]: part.split(":", 1)[1]
        for part in vector.split("/")[1:]
    }


def make_lazy_baseline(reference):
    """Score the fixed lazy answer on the same tasks."""
    rows = reference[["id", "gold_vector", "gold_score"]].copy()
    rows["valid"] = True
    rows["exact"] = rows["gold_vector"].eq(LAZY_VECTOR)
    rows["gap"] = (rows["gold_score"] - LAZY_SCORE).abs()
    lazy_metrics = vector_metrics(LAZY_VECTOR)
    for metric in METRICS:
        rows[metric] = rows["gold_vector"].map(
            lambda gold: vector_metrics(gold)[metric] == lazy_metrics[metric]
        )
    return rows


def make_summary(data, condition):
    """Make one row of summary numbers."""
    valid_rows = data[data["valid"]]
    row = {
        "Condition": condition,
        "MAD": data["gap"].mean(),
        "MAD valid only": valid_rows["gap"].mean(),
        "Exact matches": int(data["exact"].sum()),
        "Invalid answers": int((~data["valid"]).sum()),
    }
    for metric in METRICS:
        row[f"{metric} accuracy (%)"] = data[metric].mean() * 100
    return row


def compare_gaps(without, with_skill):
    """Count tasks that improved, worsened, or stayed the same."""
    paired = without[["id", "gap"]].merge(
        with_skill[["id", "gap"]],
        on="id",
        suffixes=("_without", "_with"),
        validate="one_to_one",
    )
    if len(paired) != 80:
        raise ValueError("The two conditions do not have the same 80 task ids")

    counts = {"Better": 0, "Worse": 0, "Same": 0}
    for before, after in zip(paired["gap_without"], paired["gap_with"]):
        if math.isclose(before, after, abs_tol=1e-9):
            counts["Same"] += 1
        elif after < before:
            counts["Better"] += 1
        else:
            counts["Worse"] += 1
    return counts


def save_accuracy_chart(without, with_skill):
    """Save side-by-side accuracy bars for the eight metrics."""
    positions = range(len(METRICS))
    width = 0.38
    without_accuracy = [without[metric].mean() * 100 for metric in METRICS]
    with_accuracy = [with_skill[metric].mean() * 100 for metric in METRICS]

    figure, axis = plt.subplots(figsize=(10, 5))
    axis.bar(
        [position - width / 2 for position in positions],
        without_accuracy,
        width,
        label="Without skill",
    )
    axis.bar(
        [position + width / 2 for position in positions],
        with_accuracy,
        width,
        label="With skill",
    )
    axis.set_xticks(list(positions), METRICS)
    axis.set_ylim(0, 100)
    axis.set_ylabel("Accuracy (%)")
    axis.set_title("Accuracy per metric")
    axis.legend()
    figure.tight_layout()
    figure.savefig(RESULTS_DIR / "chart_metrics.png", dpi=150)
    plt.close(figure)


def save_mad_chart(table):
    """Save MAD bars for the three conditions."""
    figure, axis = plt.subplots(figsize=(7, 5))
    axis.bar(table["Condition"], table["MAD"], color=["#888888", "#4C78A8", "#F58518"])
    axis.set_ylabel("MAD")
    axis.set_title("Mean absolute score gap")
    axis.bar_label(axis.containers[0], fmt="%.2f", padding=3)
    axis.set_ylim(0, max(table["MAD"]) + 0.3)
    figure.tight_layout()
    figure.savefig(RESULTS_DIR / "chart_mad.png", dpi=150)
    plt.close(figure)


def main():
    """Create the table, counts, and charts."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    without = read_results(RESULTS_DIR / "test_without_scored.jsonl")
    with_skill = read_results(RESULTS_DIR / "test_with_scored.jsonl")

    # Keep each task paired with the same gold answer.
    without_by_id = without.set_index("id").sort_index()
    with_by_id = with_skill.set_index("id").sort_index()
    if not without_by_id.index.equals(with_by_id.index):
        raise ValueError("The two conditions do not have the same task ids")
    if not without_by_id["gold_vector"].equals(with_by_id["gold_vector"]):
        raise ValueError("The two conditions have different gold vectors")

    lazy = make_lazy_baseline(without_by_id.reset_index())
    table = pd.DataFrame(
        [
            make_summary(lazy, "Lazy baseline"),
            make_summary(without, "Without skill"),
            make_summary(with_skill, "With skill"),
        ]
    )
    table.to_csv(RESULTS_DIR / "results_table.csv", index=False, float_format="%.2f")

    print("Results table:")
    print(table.to_string(index=False, float_format=lambda value: f"{value:.2f}"))

    counts = compare_gaps(without, with_skill)
    print("\nTask changes with the skill (by absolute score gap):")
    for label, count in counts.items():
        print(f"{label}: {count}")

    save_accuracy_chart(without, with_skill)
    save_mad_chart(table)
    print("\nSaved results/results_table.csv")
    print("Saved results/chart_metrics.png")
    print("Saved results/chart_mad.png")


if __name__ == "__main__":
    main()
