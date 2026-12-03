#!/usr/bin/env python3
"""Run Copilot on the selected CVSS tasks."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
WORKSPACE = Path("/Users/nicolas/cli_workspace")
PLUGIN_NAME = "mattpocock-skills"
ANSI_CODES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
USAGE_LINE = re.compile(
    r"^(?:Changes\s+[+-]\d+\s+[+-]\d+|AI Credits\b|Premium Requests\b|"
    r"Tokens\b|Resume\b)",
    re.IGNORECASE,
)


def parse_args():
    parser = argparse.ArgumentParser(description="Run Copilot on task files.")
    parser.add_argument("--split", choices=("dev", "test"), required=True)
    parser.add_argument(
        "--condition", choices=("with", "without"), required=True
    )
    parser.add_argument(
        "--skill", type=Path, default=Path("skill/cvss-v3-1-severity")
    )
    parser.add_argument("--ids", nargs="*")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    if args.out is None:
        args.out = Path("answers") / f"{args.split}_{args.condition}.jsonl"
    if not args.out.is_absolute():
        args.out = ROOT / args.out
    return args


def check_plugin():
    """Stop unless the extra skills plugin is disabled."""
    try:
        result = subprocess.run(
            ["copilot", "plugin", "list"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"Error: could not check Copilot plugins: {error}", file=sys.stderr)
        return False

    if result.returncode != 0:
        print("Error: copilot plugin list did not finish successfully.", file=sys.stderr)
        return False

    for line in result.stdout.splitlines():
        if PLUGIN_NAME in line:
            if "[disabled]" in line.lower():
                return True
            print(
                f"Error: {PLUGIN_NAME} must be disabled first. "
                f"Run `copilot plugin disable {PLUGIN_NAME}`.",
                file=sys.stderr,
            )
            return False

    print(
        f"Error: {PLUGIN_NAME} was not listed as disabled. "
        f"Run `copilot plugin disable {PLUGIN_NAME}`.",
        file=sys.stderr,
    )
    return False


def read_tasks(path):
    """Read task records and check their ids."""
    tasks = []
    seen = set()
    try:
        with path.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                try:
                    task = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path} line {line_number} is not valid JSON") from error
                if (
                    not isinstance(task, dict)
                    or not isinstance(task.get("id"), str)
                    or not isinstance(task.get("prompt"), str)
                ):
                    raise ValueError(f"{path} line {line_number} needs id and prompt text")
                if task["id"] in seen:
                    raise ValueError(f"duplicate task id: {task['id']}")
                seen.add(task["id"])
                tasks.append(task)
    except OSError as error:
        raise ValueError(f"cannot read {path}: {error}") from error
    return tasks


def read_saved_ids(path):
    """Return task ids already written to the output file."""
    if not path.exists():
        return set()

    ids = set()
    try:
        with path.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"{path} line {line_number} is not valid JSON"
                    ) from error
                if not isinstance(record, dict) or not isinstance(record.get("id"), str):
                    raise ValueError(f"{path} line {line_number} has no task id")
                ids.add(record["id"])
    except OSError as error:
        raise ValueError(f"cannot read {path}: {error}") from error
    return ids


def get_skill_path(skill_arg):
    """Find the skill folder, relative to this project if needed."""
    path = skill_arg if skill_arg.is_absolute() else ROOT / skill_arg
    path = path.resolve()
    if not path.is_dir():
        raise ValueError(f"skill folder does not exist: {path}")
    return path


def make_task_folder(condition, task_id, skill_path):
    """Make an empty task folder and copy only the skill when needed."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", task_id):
        raise ValueError(f"unsafe task id: {task_id}")

    base = WORKSPACE / condition
    base.mkdir(parents=True, exist_ok=True)
    folder = base / task_id

    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        folder.unlink()
    elif folder.exists():
        shutil.rmtree(folder)
    folder.mkdir()

    if condition == "with":
        skill_target = folder / ".github" / "skills" / skill_path.name
        skill_target.parent.mkdir(parents=True)
        shutil.copytree(skill_path, skill_target)
    return folder


def clean_text(text):
    return ANSI_CODES.sub("", text or "")


def model_from_usage(path):
    """Read model names from Copilot's usage file."""
    if not path.is_file():
        return None
    try:
        usage = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"Warning: could not read model usage from {path}: {error}", file=sys.stderr)
        return None

    if not isinstance(usage, dict):
        return None

    names = []
    provider_metrics = usage.get("providerModelMetrics")
    if isinstance(provider_metrics, list):
        for item in provider_metrics:
            if not isinstance(item, dict):
                continue
            name = item.get("modelDisplayName") or item.get("modelId")
            if isinstance(name, str):
                names.append(name)
        if names:
            return ", ".join(dict.fromkeys(names))

    metrics = usage.get("modelMetrics")
    if isinstance(metrics, dict):
        for key, values in metrics.items():
            if isinstance(values, dict):
                name = next(
                    (
                        values[field]
                        for field in ("model", "modelName", "modelId", "name")
                        if isinstance(values.get(field), str)
                    ),
                    None,
                )
                if name:
                    names.append(name)
                elif key not in {"total", "unknown"}:
                    names.append(key)
            elif key.lower() in {"model", "modelname", "modelid"} and isinstance(
                values, str
            ):
                names.append(values)
    elif isinstance(metrics, list):
        for values in metrics:
            if isinstance(values, dict):
                name = next(
                    (
                        values[field]
                        for field in ("model", "modelName", "modelId", "name")
                        if isinstance(values.get(field), str)
                    ),
                    None,
                )
                if name:
                    names.append(name)

    unique_names = list(dict.fromkeys(names))
    return ", ".join(unique_names) if unique_names else None


def find_model(text, usage_path=None):
    """Read the model name from usage data or the CLI output."""
    if usage_path is not None:
        model = model_from_usage(usage_path)
        if model:
            return model

    patterns = (
        r"Copilot Fusion selected\s+(.+?)\s+because",
        r"^\s*Model:\s*(.+?)\s*$",
        r"\b(?:Using|Selected) model[: ]+(.+?)\s*$",
    )
    for pattern in patterns:
        match = re.search(pattern, clean_text(text), re.IGNORECASE | re.MULTILINE)
        if match:
            return match.group(1).strip()
    return "unknown"


def get_reply(stdout):
    """Remove the model banner and usage lines from the reply."""
    lines = []
    in_tool_output = False
    for line in clean_text(stdout).splitlines():
        stripped = line.strip()
        if "Copilot Fusion selected" in stripped:
            continue
        if stripped.lower().startswith("available in your plan"):
            continue
        if in_tool_output:
            if not stripped:
                in_tool_output = False
            continue
        if stripped.startswith(("●", "✗")):
            in_tool_output = True
            continue
        if USAGE_LINE.match(stripped.strip(" │")):
            continue
        lines.append(line)
    return "\n".join(lines).strip("\n")


def save_log(
    split, condition, task_id, model, seconds, exit_code, stdout, stderr, usage
):
    """Append the full output to one log file for this task."""
    log_path = ROOT / "logs" / f"{split}_{condition}_{task_id}.txt"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8", newline="\n") as output:
        if log_path.stat().st_size:
            output.write("\n")
        output.write(
            f"=== {datetime.now().astimezone().isoformat(timespec='seconds')} "
            f"| {seconds:.2f}s | exit {exit_code} | model {model} ===\n"
        )
        for label, text in (
            ("stdout", stdout),
            ("stderr", stderr),
            ("usage JSON", usage),
        ):
            output.write(f"\n--- {label} ---\n")
            output.write(text if text else "(empty)\n")
            if text and not text.endswith("\n"):
                output.write("\n")


def run_task(task, split, condition, skill_path):
    """Run one task and return its saved fields."""
    folder = make_task_folder(condition, task["id"], skill_path)
    usage_path = folder / ".copilot-usage.json"
    command = [
        "copilot",
        "-p",
        task["prompt"],
        "--deny-tool=url",
        "--usage-output-file",
        str(usage_path),
    ]
    start = time.monotonic()
    exit_code = 127
    stdout = ""
    stderr = ""

    try:
        result = subprocess.run(
            command,
            cwd=folder,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        stdout = result.stdout
        stderr = result.stderr
        exit_code = result.returncode
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        exit_code = 124
    except OSError as error:
        stderr = str(error)

    seconds = round(time.monotonic() - start, 2)
    model = find_model(stdout + "\n" + stderr, usage_path)
    usage = ""
    if usage_path.is_file():
        try:
            usage = usage_path.read_text(encoding="utf-8")
        except OSError as error:
            print(
                f"Warning: could not read usage output {usage_path}: {error}",
                file=sys.stderr,
            )
    save_log(
        split,
        condition,
        task["id"],
        model,
        seconds,
        exit_code,
        stdout,
        stderr,
        usage,
    )
    try:
        usage_path.unlink()
    except FileNotFoundError:
        pass

    return {
        "id": task["id"],
        "condition": condition,
        "model": model,
        "response": get_reply(stdout),
        "seconds": seconds,
        "exit_code": exit_code,
    }


def main():
    args = parse_args()
    if not check_plugin():
        return 1

    try:
        all_tasks = read_tasks(ROOT / "tasks" / f"{args.split}.jsonl")
        known_ids = {task["id"] for task in all_tasks}
        if args.ids is not None:
            unknown_ids = sorted(set(args.ids) - known_ids)
            if unknown_ids:
                raise ValueError(f"unknown task ids: {', '.join(unknown_ids)}")
            wanted = set(args.ids)
            tasks = [task for task in all_tasks if task["id"] in wanted]
        else:
            tasks = all_tasks

        skill_path = None
        if args.condition == "with":
            skill_path = get_skill_path(args.skill)
        saved_ids = read_saved_ids(args.out)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    pending = [task for task in tasks if task["id"] not in saved_ids]
    skipped = len(tasks) - len(pending)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()

    try:
        with args.out.open("a", encoding="utf-8", newline="\n") as output:
            for task in tasks:
                if task["id"] in saved_ids:
                    print(f"{task['id']}: skipped (already saved)", flush=True)
                    continue
                result = run_task(task, args.split, args.condition, skill_path)
                output.write(json.dumps(result, ensure_ascii=False) + "\n")
                output.flush()
                os.fsync(output.fileno())
                print(
                    f"{task['id']}: {result['seconds']:.2f}s, "
                    f"{result['model']}, exit {result['exit_code']}",
                    flush=True,
                )
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    elapsed = round(time.monotonic() - start, 2)
    print(
        f"Done: ran {len(pending)}, skipped {skipped}, "
        f"total {elapsed:.2f}s."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
