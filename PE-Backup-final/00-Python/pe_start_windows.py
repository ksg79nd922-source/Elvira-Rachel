"""Start the Windows backup tool with folders entered for this session."""
from pathlib import Path
import sys

from pe_backup_web import BackupWebApp, serve


def normalize_path(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value.replace("\\", "/")


def ask_for_folder(label: str) -> Path:
    while True:
        value = normalize_path(input(f"{label}: "))
        path = Path(value)
        try:
            if value and path.is_absolute() and path.is_dir():
                return path
        except OSError as error:
            print(f"Cannot open this folder: {error}")
            continue
        print("Paste the full path to an existing, accessible folder.")


def main() -> int:
    report_dir = Path(__file__).resolve().parent.parent / "02-Reports"
    print("PE Backup. Paste both folder paths from File Explorer.")
    try:
        while True:
            source = ask_for_folder("Source folder to back up")
            backup = ask_for_folder("Destination backup folder")
            try:
                app = BackupWebApp(source, backup, report_dir)
            except ValueError as error:
                print(error)
                continue
            return serve(app)
    except (KeyboardInterrupt, EOFError):
        print("\nStartup cancelled.")
        return 0
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
