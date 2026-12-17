"""Normalize Windows backup paths and prepare the configuration for the web launcher."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIELDS = ("source_root", "backup_root", "report_dir")
PROMPTS = {"source_root": "Source folder to back up", "backup_root": "Destination backup folder"}


def normalize_path(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value.replace("\\", "/")


def read_inputs(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    values = {}
    for index, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if key not in FIELDS or not separator or key in values:
            raise ValueError(f"{path.name}, line {index}: use a unique setting in key=value form")
        values[key] = normalize_path(value)
    return {key: value for key, value in values.items() if value}


def ask_for_folder(key: str, inputs: Path) -> str:
    while True:
        value = normalize_path(input(f"{PROMPTS[key]}: "))
        path = Path(value)
        try:
            if value and (not path.drive or path.is_absolute()) and (inputs / path).is_dir():
                return value
        except OSError as error:
            print(f"Cannot open this folder: {error}")
            continue
        print("Paste the full path to an existing, accessible folder.")


def prepare(root: Path, prompt: bool = False) -> Path:
    inputs = root / "01-Inputs"
    reports = root / "02-Reports"
    inputs.mkdir(exist_ok=True)
    reports.mkdir(exist_ok=True)
    output = inputs / "config.json"
    legacy = root / "config.json"
    existing = output if output.exists() else legacy
    original = existing.read_bytes() if existing.exists() else None
    raw = original.decode("utf-8-sig") if original is not None else None
    overrides = read_inputs(inputs / "step_00-input-paths.txt")
    try:
        values = json.loads(raw) if raw is not None else {}
    except json.JSONDecodeError as error:
        if not all(key in overrides for key in FIELDS[:2]):
            raise ValueError(f"{existing.name} is invalid. Paste the source and backup paths "
                             "into 01-Inputs/step_00-input-paths.txt.") from error
        values = {}
    if not isinstance(values, dict):
        raise ValueError("config.json must contain a JSON object")

    prompted = False
    for key in FIELDS:
        value = overrides.get(key, values.get(key, "../02-Reports" if key == "report_dir" else ""))
        if prompt and key in PROMPTS and isinstance(value, str) and not normalize_path(value):
            if not prompted:
                print("PE Backup first-time setup. Paste both folder paths from File Explorer.")
                prompted = True
            value = ask_for_folder(key, inputs)
        if not isinstance(value, str) or not normalize_path(value):
            raise ValueError(f"Enter {key} in 01-Inputs/step_00-input-paths.txt")
        value = normalize_path(value)
        if Path(value).drive and not Path(value).is_absolute():
            raise ValueError(f"{key} must use a full drive path: {value}")
        base = existing.parent if key not in overrides and key in values else inputs
        if not Path(value).is_absolute():
            value = (base / value).resolve().as_posix()
        values[key] = value

    paths = {key: (inputs / values[key]).resolve() for key in FIELDS}
    for key in FIELDS[:2]:
        if not paths[key].is_dir():
            raise FileNotFoundError(f"{key} is unavailable: {paths[key]}")
    for index, first in enumerate(FIELDS):
        for second in FIELDS[index + 1:]:
            if paths[first].is_relative_to(paths[second]) or paths[second].is_relative_to(paths[first]):
                raise ValueError(f"{first} and {second} must be separate directories")
    paths["report_dir"].mkdir(parents=True, exist_ok=True)
    updated = json.dumps(values, ensure_ascii=False, indent=2) + "\n"
    if raw != updated or existing != output:
        backup = output.with_suffix(".json.bak")
        if existing == output and original is not None:
            try:
                with backup.open("xb") as saved:
                    saved.write(original)
            except FileExistsError:
                pass
        stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=inputs,
                                             suffix=".tmp", delete=False)
        temporary = Path(stream.name)
        try:
            with stream:
                stream.write(updated)
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launch", action="store_true")
    args = parser.parse_args()
    try:
        config = prepare(ROOT, prompt=args.launch)
    except (EOFError, KeyboardInterrupt):
        print("\nSetup cancelled.")
        return 1
    except (OSError, ValueError) as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 1
    if args.launch:
        from pe_backup_web import main as run_web
        return run_web(["--config", str(config)])
    print(config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
