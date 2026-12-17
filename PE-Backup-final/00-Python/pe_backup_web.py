#!/usr/bin/env python3
"""Browse, compare and copy selected PE results from a local web page."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import stat
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, urlsplit

from pe_backup_tool import (CHUNK, FileInfo, Inventory, child_path, compare,
                            disk_space, format_ns, hong_kong_now, inventory,
                            is_ignored_file, latest_file_time, save_report, sha256)


def linked(path: Path) -> bool:
    metadata = path.lstat()
    return stat.S_ISLNK(metadata.st_mode) or getattr(metadata, "st_reparse_tag", 0) == 0xA0000003


def checked_path(root: Path, relative: str) -> Path:
    posix = PurePosixPath(relative)
    if relative and (not posix.parts or posix.as_posix() != relative or posix.is_absolute()
                     or ".." in posix.parts or any("\\" in part or ":" in part for part in posix.parts)):
        raise ValueError("Invalid relative path")
    current = root
    for part in posix.parts:
        current /= part
        try:
            if linked(current):
                raise ValueError(f"Link or junction unsupported: {current}")
        except (FileNotFoundError, NotADirectoryError):
            pass
    return child_path(root, relative)


def info(path: Path) -> FileInfo:
    metadata = path.stat()
    return FileInfo(metadata.st_size, metadata.st_mtime_ns, metadata.st_atime_ns)


def file_inventory(path: Path, name: str) -> Inventory:
    metadata = info(path)
    return Inventory({name: metadata}, set(), 0, metadata.modified_ns, metadata.accessed_ns)


def safe_copy_file(source: Path, target: Path, source_root: Path, backup_root: Path,
                   expected: FileInfo | None = None, progress=None) -> str:
    source = checked_path(source_root, source.relative_to(source_root).as_posix())
    target = checked_path(backup_root, target.relative_to(backup_root).as_posix())
    before = info(source)
    if not source.is_file() or (expected and
            (before.size, before.modified_ns) != (expected.size, expected.modified_ns)):
        raise ValueError(f"Source changed. Scan again: {source}")
    if target.exists():
        if expected is None and target.is_file() and sha256(source) == sha256(target):
            return "already matched"
        return "conflict — existing backup was preserved"

    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".pe-copy-{secrets.token_hex(12)}.partial")
    digest = hashlib.sha256()
    copied = 0
    destination = temporary.open("xb")
    try:
        with destination, source.open("rb") as origin:
            for chunk in iter(lambda: origin.read(CHUNK), b""):
                destination.write(chunk)
                digest.update(chunk)
                copied += len(chunk)
                if progress:
                    progress(copied)
        after = info(source)
        if copied != before.size or (after.size, after.modified_ns) != (before.size, before.modified_ns):
            raise ValueError(f"Source changed during copy: {source}")
        if progress:
            progress(copied, verifying=True)
        if sha256(temporary) != digest.hexdigest():
            raise OSError(f"Copy verification failed: {source}")
        shutil.copystat(source, temporary)
        checked_path(backup_root, target.relative_to(backup_root).as_posix())
        try:
            if os.name == "nt":
                temporary.rename(target)
            else:
                os.link(temporary, target)
        except FileExistsError:
            return "conflict — backup appeared during copy and was preserved"
    finally:
        if os.name == "nt" and temporary.exists():
            temporary.chmod(stat.S_IWRITE)
        temporary.unlink(missing_ok=True)
    return "copied and SHA-256 verified"


@dataclass
class Scope:
    relative: str
    folder: bool
    source: Path
    target: Path
    left: Inventory
    right: Inventory | None
    result: dict
    verification_seconds: float
    blocked: bool = False

    def summary(self) -> dict:
        return {"path": self.relative, "source": sum(f.size for f in self.left.files.values()),
                "backup": None if self.right is None else sum(f.size for f in self.right.files.values()),
                "status": self.result["status"]}

    def report_row(self, scanned_at: str) -> dict:
        return {**self.result, "job": self.relative, "scope": "job" if self.folder else "root_file",
                "source": str(self.source), "backup": str(self.target),
                "file_count": len(self.left.files), "size_bytes": self.summary()["source"],
                "folder_modified": format_ns(self.left.folder_modified_ns),
                "folder_accessed": format_ns(self.left.folder_accessed_ns),
                "latest_file_modified": latest_file_time(self.left, "modified_ns"),
                "latest_file_accessed": latest_file_time(self.left, "accessed_ns"),
                "scanned_at": scanned_at, "source_scan_seconds": self.left.seconds,
                "backup_scan_seconds": self.right.seconds if self.right else 0,
                "verification_seconds": self.verification_seconds, "copy_result": None}


class BackupWebApp:
    @classmethod
    def from_config(cls, config_path: Path) -> BackupWebApp:
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
        return cls(*(config_path.parent / Path(config[key]).expanduser()
                     for key in ("source_root", "backup_root", "report_dir")))

    def __init__(self, source_root: Path, backup_root: Path, report_dir: Path):
        self.source_root, self.backup_root, self.report_dir = (
            path.resolve() for path in (source_root, backup_root, report_dir))
        if any(a.is_relative_to(b) or b.is_relative_to(a) for a, b in
               ((self.source_root, self.backup_root), (self.report_dir, self.source_root),
                (self.report_dir, self.backup_root))):
            raise ValueError("Source, backup and report directories must be separate")
        self.csrf = secrets.token_urlsafe(32)
        self.lock = threading.Lock()
        self.state = {"id": None, "running": False}
        self.snapshot = None
        self.scopes: list[Scope] = []
        self.scanned_at = ""
        self.scan_seconds = 0.0

    def list_folder(self, relative: str) -> list[dict]:
        folder = checked_path(self.source_root, relative)
        items = []
        with os.scandir(folder) as entries:
            for entry in entries:
                if is_ignored_file(Path(entry.name)) or entry.is_symlink():
                    continue
                is_folder = entry.is_dir(follow_symlinks=False)
                if (os.name == "nt" and is_folder
                        and getattr(entry.stat(follow_symlinks=False), "st_reparse_tag", 0) == 0xA0000003):
                    continue
                if is_folder or entry.is_file(follow_symlinks=False):
                    items.append({"name": entry.name, "folder": is_folder})
        return sorted(items, key=lambda item: (not item["folder"], item["name"].casefold()))

    def update(self, message: str, done: int = 0, total: int | None = None, detail: str = ""):
        with self.lock:
            self.state.update(message=message, done=done, total=total, detail=detail)

    def start(self, action: str, payload: dict) -> str:
        paths = []
        with self.lock:
            if self.state["running"]:
                raise ValueError("An operation is already running")
            if action == "scan":
                paths = payload.get("paths")
                if (not isinstance(paths, list) or not paths
                        or any(not isinstance(path, str) or not path for path in paths)):
                    raise ValueError("Select files or folders to scan")
                selected = set(paths)
                paths = sorted(path for path in selected
                               if not any(parent.as_posix() in selected for parent in PurePosixPath(path).parents))
                self.snapshot = None
            elif not self.snapshot or payload.get("snapshot") != self.snapshot:
                raise ValueError("Scan the selection before copying")
            job_id = secrets.token_urlsafe(24)
            self.state = {"id": job_id, "running": True, "message": "Starting"}
            threading.Thread(target=self.run, args=(action, paths),
                             daemon=True).start()
        return job_id

    def run(self, action: str, paths: list[str]):
        try:
            if action == "scan":
                started = time.perf_counter()
                scopes = [self.scan_scope(relative, index, len(paths))
                          for index, relative in enumerate(paths, start=1)]
                scanned_at = hong_kong_now()
                self.scan_seconds = time.perf_counter() - started
                self.write_reports(scopes, scanned_at)
                self.scopes = scopes
                self.scanned_at = scanned_at
                self.snapshot = secrets.token_urlsafe(24)
                messages = []
            else:
                self.snapshot = None
                messages = self.copy()
                self.write_reports(self.scopes, self.scanned_at)
            with self.lock:
                self.state.update(running=False, snapshot=self.snapshot,
                                  rows=[scope.summary() for scope in self.scopes], messages=messages)
        except Exception as error:
            with self.lock:
                self.snapshot = None
                self.state.update(running=False, error=str(error))

    def scan_scope(self, relative: str, index: int, total: int) -> Scope:
        source = checked_path(self.source_root, relative)
        target = checked_path(self.backup_root, relative)
        if is_ignored_file(source) or not (source.is_dir() or source.is_file()):
            raise ValueError(f"Source unavailable: {source}")
        if not self.backup_root.is_dir():
            raise FileNotFoundError(f"Backup directory unavailable: {self.backup_root}")
        folder = source.is_dir()
        label = f"Selection {index} / {total}"

        def read_tree(path: Path, side: str) -> Inventory:
            def progress(current, count):
                self.update(f"Scanning {side} · {current}", detail=f"{label} · {count:,} files listed")
            return inventory(path, progress=progress)

        self.update(f"Scanning {relative}", detail=label)
        left = read_tree(source, "source") if folder else file_inventory(source, source.name)
        right = None
        blocked = target.exists() and (target.is_dir() != folder or (not folder and not target.is_file()))
        if target.exists() and not blocked:
            right = read_tree(target, "backup") if folder else file_inventory(target, source.name)
        verify_started = time.perf_counter()
        result = compare(source if folder else source.parent, target if folder else target.parent,
                         left, right, progress=lambda path, done, count:
                         self.update(f"Comparing {path}", done, count, label))
        if blocked:
            result["status"] = "DIFFERENT"
            result["differences"].append("Backup path has a different entry type")
        return Scope(relative, folder, source, target, left, right, result,
                     time.perf_counter() - verify_started, blocked)

    def write_reports(self, scopes: list[Scope], scanned_at: str):
        self.update("Writing reports")
        rows = [scope.report_row(scanned_at) for scope in scopes]
        rows.sort(key=lambda row: (-row["size_bytes"], row["job"].casefold()))
        save_report({"created_at": scanned_at, "source_root": str(self.source_root),
                     "backup_root": str(self.backup_root), "source_disk": disk_space(self.source_root),
                     "backup_disk": disk_space(self.backup_root),
                     "jobs": rows, "total_seconds": self.scan_seconds,
                     "source_scan_seconds": sum(scope.left.seconds for scope in scopes)},
                    self.report_dir, None)

    def copy(self) -> list[str]:
        sizes = [item["source_size_bytes"] for scope in self.scopes if not scope.blocked
                 for item in scope.result["file_results"] if item["status"] == "MISSING_IN_BACKUP"]
        total_bytes = sum(sizes)
        total_files = len(sizes)
        completed_bytes = 0
        count = 0
        copied = 0
        messages = []
        failed = 0
        skipped = sum(item["status"] in {"SIZE_DIFFERENT", "CONTENT_DIFFERENT"}
                      for scope in self.scopes for item in scope.result["file_results"])
        for scope in self.scopes:
            if scope.blocked:
                messages.append(f"{scope.relative}: backup path has a different entry type")
                continue
            right = scope.right or Inventory({}, set(), 0, 0, 0)
            known_equal = {item["path"]: item["content_equal"] for item in scope.result["file_results"]
                           if item["content_equal"] is not None}
            created = False
            if scope.folder:
                for directory in ["", *sorted(scope.left.directories - right.directories)]:
                    location = scope.target / directory
                    self.update(f"Preparing folder {location}", completed_bytes, total_bytes or None)
                    try:
                        checked_path(self.backup_root, location.relative_to(self.backup_root).as_posix())
                        location.mkdir(parents=True, exist_ok=True)
                        if directory:
                            right.directories.add(directory)
                        created = True
                    except (OSError, ValueError) as error:
                        failed += 1
                        if len(messages) < 20:
                            messages.append(str(error))
            for item in scope.result["file_results"]:
                if item["status"] != "MISSING_IN_BACKUP":
                    continue
                name = item["path"]
                source = scope.source / name if scope.folder else scope.source
                target = scope.target / name if scope.folder else scope.target

                def progress(current, verifying=False):
                    phase = "Verifying" if verifying else "Copying"
                    self.update(f"{phase} {source}", completed_bytes + current, total_bytes or None,
                                f"File {count + 1:,} / {total_files:,}")

                try:
                    progress(0)
                    result = safe_copy_file(source, target, self.source_root, self.backup_root,
                                            scope.left.files[name], progress)
                    if result != "copied and SHA-256 verified":
                        raise OSError(f"{target}: {result}")
                    right.files[name] = scope.left.files[name]
                    known_equal[name] = True
                    copied += 1
                    created = True
                except (OSError, ValueError) as error:
                    failed += 1
                    if len(messages) < 20:
                        messages.append(str(error))
                completed_bytes += item["source_size_bytes"]
                count += 1
            if created:
                scope.right = right
            source_base = scope.source if scope.folder else scope.source.parent
            target_base = scope.target if scope.folder else scope.target.parent
            scope.result = compare(source_base, target_base, scope.left, scope.right, known_equal=known_equal)
        return [f"{copied:,} / {total_files:,} files copied and verified. "
                f"{skipped:,} differing files preserved. {failed:,} copy or directory errors.", *messages]


class Handler(BaseHTTPRequestHandler):
    def send_content(self, body: bytes, content_type: str, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data: dict, status: int = 200):
        self.send_content(json.dumps(data).encode(), "application/json", status)

    def local_host(self) -> bool:
        if self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}":
            return True
        self.send_json({"error": "Open the tool using its local 127.0.0.1 address"}, 403)
        return False

    def do_GET(self):
        if not self.local_host():
            return
        app = self.server.app
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        try:
            if url.path == "/":
                page = Path(__file__).with_name("pe_backup_web.html").read_text(encoding="utf-8")
                self.send_content(page.replace("__CSRF__", app.csrf).encode(), "text/html; charset=utf-8")
            elif url.path == "/folder":
                self.send_json({"items": app.list_folder(query.get("path", [""])[0])})
            elif url.path == "/job":
                with app.lock:
                    state = dict(app.state)
                if query.get("id", [""])[0] != state["id"]:
                    self.send_json({"error": "Operation expired"}, 404)
                else:
                    self.send_json(state)
            elif url.path in {"/report.csv", "/file_report.csv", "/report.json", "/index.html"}:
                report_path = app.report_dir / url.path[1:]
                media_type = {".json": "application/json", ".csv": "text/csv", ".html": "text/html"}
                self.send_content(report_path.read_bytes(), media_type[report_path.suffix] + "; charset=utf-8")
            else:
                self.send_json({"error": "Page not found"}, 404)
        except FileNotFoundError as error:
            self.send_json({"error": str(error)}, 404)
        except (OSError, ValueError) as error:
            self.send_json({"error": str(error)}, 400)

    def do_POST(self):
        if not self.local_host():
            return
        app = self.server.app
        action = urlsplit(self.path).path.strip("/")
        if action not in {"scan", "copy"}:
            self.send_json({"error": "Page not found"}, 404)
            return
        if self.headers.get("X-Backup-Token") != app.csrf:
            self.send_json({"error": "Invalid request token"}, 403)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4 * 1024 * 1024:
                raise ValueError("Invalid request size")
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise ValueError("Invalid request")
            self.send_json({"id": app.start(action, payload)}, 202)
        except ValueError as error:
            self.send_json({"error": str(error)}, 400)


def serve(app: BackupWebApp, port: int = 8765) -> int:
    try:
        with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
            server.app = app
            url = f"http://127.0.0.1:{server.server_port}/"
            print(f"Backup tool: {url}\nKeep this window open while using the tool.", flush=True)
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    try:
        app = BackupWebApp.from_config(args.config)
    except (OSError, ValueError, KeyError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return serve(app, args.port)


if __name__ == "__main__":
    raise SystemExit(main())
