#!/usr/bin/env python3
"""Find CVSS vectors in agent replies and score their answers."""

import argparse
import json
import sys
from pathlib import Path


METRIC_VALUES = (
    ("AV", {"N", "A", "L", "P"}),
    ("AC", {"L", "H"}),
    ("PR", {"N", "L", "H"}),
    ("UI", {"N", "R"}),
    ("S", {"U", "C"}),
    ("C", {"N", "L", "H"}),
    ("I", {"N", "L", "H"}),
    ("A", {"N", "L", "H"}),
)
TRAILING_PUNCTUATION = ".,;:!?`\"')]} "
ROOT = Path(__file__).resolve().parent


def find_vector(reply):
    """Return the last valid CVSS vector, or 'invalid'."""
    start = reply.rfind("CVSS:3.1")
    if start == -1:
        return "invalid"

    # Read the vector up to the next space and ignore sentence punctuation.
    candidate = reply[start:].split(maxsplit=1)[0].rstrip(TRAILING_PUNCTUATION)
    parts = candidate.split("/")
    if len(parts) != len(METRIC_VALUES) + 1 or parts[0] != "CVSS:3.1":
        return "invalid"

    for part, (expected_metric, allowed_values) in zip(parts[1:], METRIC_VALUES):
        pieces = part.split(":")
        if (
            len(pieces) != 2
            or pieces[0] != expected_metric
            or pieces[1] not in allowed_values
        ):
            return "invalid"

    return candidate


def check_examples():
    """Check one, two, missing, and broken vectors."""
    one_vector = "The result is CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H."
    two_vectors = (
        "First CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; "
        "then CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H"
    )
    no_vector = "The reply does not contain a score."
    broken_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"

    assert find_vector(one_vector) == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert find_vector(two_vectors) == (
        "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H"
    )
    assert find_vector(no_vector) == "invalid"
    assert find_vector(broken_vector) == "invalid"

    low_vector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
    high_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert score_vector(low_vector) == 5.5
    assert score_vector(high_vector) == 9.8

    gold = [{"id": "t001", "split": "dev", "gt": high_vector, "url": ""}]
    answers = [{"id": "t001", "response": high_vector}]
    results, _, _ = build_results(gold, answers)
    assert results[0]["gap"] == 0.0
    print("Score checks passed: exact answer 0.00; test vectors 5.5 and 9.8.")


def score_vector(vector):
    """Return a CVSS base score using the cvss package."""
    try:
        from cvss import CVSS3, CVSS3Error
    except ImportError as error:
        raise ValueError(
            "Install the required package with: python3 -m pip install cvss"
        ) from error

    try:
        return float(CVSS3(vector).base_score)
    except CVSS3Error as error:
        raise ValueError(f"cannot score CVSS vector {vector}: {error}") from error


def read_jsonl(path, required_fields, label):
    """Read JSON records and check the fields we need."""
    records = []
    try:
        with path.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"{label} line {line_number} is not valid JSON"
                    ) from error
                if not isinstance(record, dict) or not required_fields.issubset(record):
                    raise ValueError(
                        f"{label} line {line_number} needs these keys: "
                        f"{', '.join(sorted(required_fields))}"
                    )
                if not isinstance(record["id"], str) or not record["id"]:
                    raise ValueError(f"{label} line {line_number} has an invalid id")
                records.append(record)
    except OSError as error:
        raise ValueError(f"cannot read {label} file {path}: {error}") from error

    return records


def vector_metrics(vector):
    """Return the eight values from a vector."""
    return {
        part.split(":", 1)[0]: part.split(":", 1)[1]
        for part in vector.split("/")[1:]
    }


def build_results(gold_records, answer_records, include_missing=True):
    """Score tasks and keep a row for each selected task."""
    gold_by_id = {}
    for record in gold_records:
        task_id = record["id"]
        if task_id in gold_by_id:
            raise ValueError(f"duplicate id in gold file: {task_id}")
        if record["split"] not in {"dev", "test"}:
            raise ValueError(f"unknown split for {task_id}: {record['split']}")
        if not isinstance(record["gt"], str):
            raise ValueError(f"invalid gold vector for {task_id}")
        gold_by_id[task_id] = record

    if not gold_records:
        raise ValueError("gold file has no tasks")

    answers_by_id = {}
    for record in answer_records:
        task_id = record["id"]
        if task_id in answers_by_id:
            raise ValueError(f"duplicate id in answers file: {task_id}")
        if not isinstance(record["response"], str):
            raise ValueError(f"response for {task_id} must be text")
        answers_by_id[task_id] = record

    unknown_ids = sorted(set(answers_by_id) - set(gold_by_id))
    missing_ids = (
        [task_id for task_id in gold_by_id if task_id not in answers_by_id]
        if include_missing
        else []
    )
    results = []

    task_ids = list(gold_by_id) if include_missing else list(answers_by_id)
    for task_id in task_ids:
        if task_id not in gold_by_id:
            continue
        gold = gold_by_id[task_id]
        missing = task_id not in answers_by_id
        answer = {} if missing else answers_by_id[task_id]
        response = None if missing else answer["response"]
        agent_vector = "invalid" if missing else find_vector(response)
        gold_vector = gold["gt"]
        correct_score = score_vector(gold_vector)

        agent_score = None
        valid = False
        if agent_vector != "invalid":
            try:
                agent_score = score_vector(agent_vector)
            except ValueError:
                agent_vector = "invalid"
            else:
                valid = True

        if not valid:
            gap = 10.0
            exact = False
            status = "missing" if missing else "invalid"
            agent_metrics = {}
        else:
            gap = abs(correct_score - agent_score)
            exact = agent_vector == gold_vector
            status = "valid"
            agent_metrics = vector_metrics(agent_vector)

        correct_metrics = vector_metrics(gold_vector)
        metric_matches = {
            name: valid and agent_metrics.get(name) == correct_metrics[name]
            for name, _ in METRIC_VALUES
        }
        condition = answer.get("condition", "unknown")
        model = answer.get("model", "unknown")
        seconds = answer.get("seconds")

        results.append(
            {
                "id": task_id,
                "split": gold["split"],
                "condition": condition,
                "model": model,
                "vector": agent_vector,
                "valid": valid,
                "agent_score": agent_score,
                "correct_score": correct_score,
                "gap": gap,
                "exact": exact,
                **metric_matches,
                "seconds": seconds,
                "response": response,
                "agent_vector": agent_vector,
                "gold_vector": gold_vector,
                "gold_score": correct_score,
                "difference": gap,
                "status": status,
            }
        )

    return results, missing_ids, unknown_ids


def summarize(results, label):
    """Print the average difference and answer counts."""
    count = len(results)
    if count == 0:
        print(f"{label}: no tasks")
        return

    average = sum(row["difference"] for row in results) / count
    invalid = sum(row["status"] == "invalid" for row in results)
    missing = sum(row["status"] == "missing" for row in results)
    exact = sum(row["exact"] for row in results)
    percentage = exact * 100 / count
    print(
        f"{label}: mean difference {average:.2f}; invalid {invalid}; "
        f"missing {missing}; exact {exact}/{count} ({percentage:.1f}%)."
    )


def summarize_runner_results(results):
    """Print the runner summary and metric accuracy."""
    count = len(results)
    if count == 0:
        print("No tasks to score.")
        return

    mad = sum(row["gap"] for row in results) / count
    valid_rows = [row for row in results if row["valid"]]
    valid_mad = (
        f"{sum(row['gap'] for row in valid_rows) / len(valid_rows):.2f}"
        if valid_rows
        else "n/a"
    )
    exact = sum(row["exact"] for row in results)
    invalid = count - len(valid_rows)
    print(
        f"Tasks: {count}; MAD (invalid=10): {mad:.2f}; "
        f"MAD over valid answers: {valid_mad}; exact: {exact}/{count}; "
        f"invalid: {invalid}."
    )
    accuracy = ", ".join(
        f"{name}: {sum(row[name] for row in results)}/{count}"
        for name, _ in METRIC_VALUES
    )
    print(f"Metric accuracy: {accuracy}")


def main():
    parser = argparse.ArgumentParser(
        description="Score agent CVSS answers against the private answer key."
    )
    parser.add_argument("answers", type=Path, help="JSONL file with id and response")
    parser.add_argument(
        "--output",
        type=Path,
        help="per-task results file (default: scores.jsonl for old files, results/<answers>_scored.jsonl for runner files)",
    )
    args = parser.parse_args()

    try:
        gold_records = read_jsonl(
            ROOT / "private" / "gold.jsonl", {"id", "split", "gt", "url"}, "gold"
        )
        answer_records = read_jsonl(args.answers, {"id", "response"}, "answers")
        runner_fields = {"condition", "model", "seconds", "exit_code"}
        runner_output = bool(answer_records) and all(
            runner_fields.issubset(record) for record in answer_records
        )
        results, missing_ids, unknown_ids = build_results(
            gold_records, answer_records, include_missing=not runner_output
        )
        output_path = args.output
        if output_path is None:
            output_path = (
                ROOT / "results" / f"{args.answers.stem}_scored.jsonl"
                if runner_output
                else ROOT / "scores.jsonl"
            )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8", newline="\n") as output:
            for result in results:
                output.write(json.dumps(result, ensure_ascii=False) + "\n")
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if runner_output:
        summarize_runner_results(results)
    else:
        summarize([row for row in results if row["split"] == "dev"], "Practice")
        summarize([row for row in results if row["split"] == "test"], "Test")
        summarize(results, "All")

    print(f"Saved per-task results to {output_path}.")
    print(f"Missing answer ids: {', '.join(missing_ids) if missing_ids else 'none'}")
    print(f"Unknown answer ids: {', '.join(unknown_ids) if unknown_ids else 'none'}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        check_examples()
        print("Vector parser checks passed.")
    else:
        raise SystemExit(main())
