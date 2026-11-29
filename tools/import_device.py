#!/usr/bin/env python3
"""Import Endfield 1.7.2 v71 resources over USB or verify their local inventory offline."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import subprocess
import sys
import tempfile


PACKAGE = "com.gryphline.endfield.gp"
VERSION = "1.7.2"
VERSION_CODE = 71
RELEASE = "android-1.7.2-v71"
APP_FILES = f"/sdcard/Android/data/{PACKAGE}/files"
VFS = f"{APP_FILES}/VFS"
OBB = f"/sdcard/Android/obb/{PACKAGE}"
INDEXES = ("index_initial.json", "index_main.json")
MAX_FILES = 100_000
MAX_BATCH_FILES = 64
MAX_BATCH_BYTES = 512 * 1024 * 1024
MAX_INVENTORY_BYTES = 64 * 1024 * 1024
APK_NAME = r"(?:base|split_[A-Za-z0-9_.+-]+)\.apk"
APK_PATH = re.compile(r"/data/app/(?:[A-Za-z0-9_.~+=-]+/)+" + APK_NAME)
OBB_NAME = re.compile(rf"(?:main|patch)\.[0-9]+\.{re.escape(PACKAGE)}\.obb")
RECEIPT_PATH = "metadata/device-import-receipt.json"
INVENTORY_PATH = f"manifests/{RELEASE}-installed-resources.json"
PAYLOAD_PATH = f"payload/{RELEASE}"


class ImportError(Exception):
    """An import could not be completed safely."""


@dataclass(frozen=True)
class File:
    remote: str
    relative: str


@dataclass(frozen=True)
class Digest:
    size: int
    sha256: str


class Device:
    def __init__(self, adb, timeout):
        self.adb = adb
        self.timeout = timeout

    def run(self, args, script=None):
        try:
            result = subprocess.run([self.adb, "-d", *args], input=script, capture_output=True,
                                    timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            raise ImportError(f"ADB {args[0]} timed out after {self.timeout}s") from None
        if result.returncode:
            raise ImportError(f"ADB {args[0]} failed (exit {result.returncode}); check USB authorization and file availability")
        return result.stdout

    def shell(self, script):
        return self.run(["shell", "-T", "sh", "-s"], script.encode("utf-8"))

    def check_version(self):
        output = self.shell(f"dumpsys package {PACKAGE} | sed -n '/^[[:space:]]*versionCode=/p; /^[[:space:]]*versionName=/p'\n")
        names = set(re.findall(rb"(?m)^\s*versionName=(\S+)", output))
        codes = set(re.findall(rb"(?m)^\s*versionCode=(\d+)\b", output))
        if names != {VERSION.encode("ascii")} or codes != {str(VERSION_CODE).encode("ascii")}:
            raise ImportError(f"Expected installed {PACKAGE} {VERSION} (versionCode {VERSION_CODE})")

    def sources(self):
        package_paths = self.shell(f"pm path {PACKAGE}\n").decode("utf-8").splitlines()
        apks = []
        for line in package_paths:
            path = line.removeprefix("package:")
            if path == line or not APK_PATH.fullmatch(path) or {".", ".."}.intersection(path.split("/")):
                raise ImportError("Package manager returned an unexpected APK location")
            apks.append(File(path, f"packages/{PurePosixPath(path).name}"))
        if sum(file.relative == "packages/base.apk" for file in apks) != 1:
            raise ImportError("Package manager did not report exactly one installed base APK")

        indices = "\n".join(
            f"if [ -f '{APP_FILES}/{name}' ] && [ ! -L '{APP_FILES}/{name}' ]; then printf '%s\\0' '{APP_FILES}/{name}'; fi"
            for name in INDEXES
        )
        resources = self.shell(f"""
set -e
if [ -d '{APP_FILES}' ] && [ ! -L '{APP_FILES}' ]; then
    {indices}
    if [ -d '{VFS}' ] && [ ! -L '{VFS}' ]; then find '{VFS}' -type f -print0; fi
fi
if [ -d '{OBB}' ] && [ ! -L '{OBB}' ]; then find '{OBB}' -maxdepth 1 -type f -name '*.obb' -print0; fi
""")
        files = apks[:]
        for path in nul_fields(resources):
            if path.startswith(f"{VFS}/") or path in {f"{APP_FILES}/{name}" for name in INDEXES}:
                relative = f"device-files/{path.removeprefix(APP_FILES + '/')}"
            elif path.startswith(f"{OBB}/") and OBB_NAME.fullmatch(path.removeprefix(OBB + "/")):
                relative = f"obb/{path.removeprefix(OBB + '/')}"
            else:
                continue
            files.append(File(path, relative))
        if len(files) > MAX_FILES:
            raise ImportError("Resource inventory exceeds the supported file count")
        check_paths(files)
        return sorted(files, key=lambda file: file.relative)

    def fingerprint(self, files):
        paths = " ".join(shlex.quote(file.remote) for file in files)
        output = self.shell(f"""
set -e
set -- {paths}
for path do
    [ -f "$path" ] && [ ! -L "$path" ] || exit 1
    before=$(stat -c '%s:%Y' "$path")
    hash=$(sha256sum < "$path")
    after=$(stat -c '%s:%Y' "$path")
    [ "$before" = "$after" ] || exit 1
    printf '%s\\0%s\\0' "${{before%%:*}}" "${{hash%% *}}"
done
""")
        fields = nul_fields(output)
        if len(fields) != 2 * len(files):
            raise ImportError("Phone hash record count did not match the inventory")
        digests = {}
        for index, file in enumerate(files):
            size, sha256 = fields[index * 2:index * 2 + 2]
            if not size.isascii() or not size.isdecimal() or not re.fullmatch(r"[0-9a-f]{64}", sha256):
                raise ImportError("Phone returned an invalid resource fingerprint")
            digests[file] = Digest(int(size), sha256)
        return digests


def nul_fields(output):
    if not output:
        return []
    if not output.endswith(b"\0"):
        raise ImportError("ADB output ended in an incomplete record")
    return output[:-1].decode("utf-8").split("\0")


def check_paths(files):
    known = {}
    for file in files:
        parts = file.relative.split("/")
        for index, part in enumerate(parts):
            if (not part or part.endswith((".", " ")) or part.casefold() == ".git"
                    or re.search(r'[<>:"\\|?*\x00-\x1f\x7f]', part)
                    or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])",
                                    part.split(".", 1)[0].rstrip())):
                raise ImportError(f"Unsafe destination {file.relative!r}")
            prefix = "/".join(parts[:index + 1])
            key = prefix.casefold()
            is_file = index == len(parts) - 1
            previous = known.get(key)
            if previous is not None and (previous != (prefix, False) or is_file):
                raise ImportError(f"Duplicate or conflicting destination {prefix!r}")
            known[key] = (prefix, is_file)


def local_path(root, relative):
    path = root / relative
    if path.resolve() != path:
        raise ImportError(f"Destination uses a redirected path: {relative!r}")
    return path


def matches(path, digest):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_size != digest.size:
        return False
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == digest.sha256


def batches(files, digests):
    groups = {}
    for file in files:
        groups.setdefault(PurePosixPath(file.relative).parent.as_posix(), []).append(file)
    for directory, group in groups.items():
        batch, size = [], 0
        for file in group:
            file_size = digests[file].size
            if batch and (len(batch) == MAX_BATCH_FILES or size + file_size > MAX_BATCH_BYTES):
                yield directory, batch
                batch, size = [], 0
            batch.append(file)
            size += file_size
        if batch:
            yield directory, batch


def pull_batch(device, root, directory, files, digests, retries):
    target = local_path(root, directory)
    target.mkdir(parents=True, exist_ok=True)
    pending = files[:]
    last_failure = None
    for attempt in range(retries + 1):
        with tempfile.TemporaryDirectory(prefix=".device-pull-", dir=target) as temp:
            try:
                device.run(["pull", *(file.remote for file in pending), temp])
            except ImportError as failure:
                last_failure = failure
            verified = []
            for file in pending:
                temporary = Path(temp) / PurePosixPath(file.relative).name
                if matches(temporary, digests[file]):
                    temporary.replace(local_path(root, file.relative))
                    verified.append(file)
            pending = [file for file in pending if file not in verified]
            if not pending:
                return
    raise ImportError(f"{len(pending)} files still missing or mismatched in {directory!r}") from last_failure


def save_receipt(root, files, digests, missing):
    receipt = local_path(root, RECEIPT_PATH)
    present = {file.relative for file in files}
    summary = {
        "schema": 1,
        "package": PACKAGE,
        "version_name": VERSION,
        "version_code": VERSION_CODE,
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "complete_for_inventory": not missing,
        "sources": {
            "apk_files": sum(path.startswith("packages/") for path in present),
            "vfs_files": sum(path.startswith("device-files/VFS/") for path in present),
            "obb_files": sum(path.startswith("obb/") for path in present),
            "indexes_absent_or_unreadable": [name for name in INDEXES if f"device-files/{name}" not in present],
        },
        "files": {file.relative: {"bytes": digests[file].size, "sha256": digests[file].sha256,
                                  "verified": file not in missing} for file in files},
    }
    write_json(receipt, summary)
    return receipt


def write_json(path, data, newline=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as output:
            json.dump(data, output, indent=2, sort_keys=True)
            output.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ImportError("Inventory document contains duplicate JSON keys")
        result[key] = value
    return result


def read_inventory_json(path):
    with path.open("rb") as source:
        data = source.read(MAX_INVENTORY_BYTES + 1)
    if len(data) > MAX_INVENTORY_BYTES:
        raise ImportError("Inventory document exceeds the supported size")
    try:
        return json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise ImportError("Inventory document is not valid JSON") from None


def check_installed_paths(paths):
    if "packages/base.apk" not in paths or len(paths) > MAX_FILES:
        raise ImportError("Inventory has an incomplete or invalid file list")
    check_paths(File("", relative) for relative in paths)
    for relative in paths:
        category, _, name = relative.partition("/")
        if not (category == "packages" and re.fullmatch(APK_NAME, name)
                or category == "device-files" and (name in INDEXES or name.startswith("VFS/"))
                or category == "obb" and OBB_NAME.fullmatch(name)):
            raise ImportError(f"Path is outside the installed resource scope: {relative!r}")


def read_digest(relative, entry):
    if (type(entry.get("bytes")) is not int or entry["bytes"] < 0
            or not isinstance(entry.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
        raise ImportError(f"Invalid verified digest for {relative!r}")
    return Digest(entry["bytes"], entry["sha256"])


def load_completed_receipt(root):
    value = read_inventory_json(local_path(root, RECEIPT_PATH))
    if (not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("package") != PACKAGE or value.get("version_name") != VERSION
            or type(value.get("version_code")) is not int or value["version_code"] != VERSION_CODE
            or value.get("complete_for_inventory") is not True):
        raise ImportError(f"Expected a completed {PACKAGE} {RELEASE} device receipt")

    entries = value.get("files")
    if not isinstance(entries, dict):
        raise ImportError("Device receipt has an incomplete or invalid file list")
    check_installed_paths(entries)
    digests = {}
    for relative, entry in entries.items():
        if not isinstance(entry, dict) or entry.get("verified") is not True:
            raise ImportError(f"Invalid verified digest for {relative!r}")
        digests[relative] = read_digest(relative, entry)
    return digests


def verify_local_payload(root, digests):
    for relative, digest in digests.items():
        if not matches(local_path(root, relative), digest):
            raise ImportError(f"Local file is missing or mismatched: {relative!r}")


def create_offline_inventory(project, root):
    digests = load_completed_receipt(root)
    verify_local_payload(root, digests)
    files = [{"path": f"{PAYLOAD_PATH}/{relative}", "bytes": digest.size, "sha256": digest.sha256}
             for relative, digest in sorted(digests.items())]

    inventory = local_path(project, INVENTORY_PATH)
    write_json(inventory, {
        "schema": 1,
        "platform": "android",
        "package": PACKAGE,
        "version": VERSION,
        "version_code": VERSION_CODE,
        "file_count": len(files),
        "total_bytes": sum(digest.size for digest in digests.values()),
        "files": files,
    }, newline="\n")
    print(f"Verified {len(files)} local files. Inventory {INVENTORY_PATH}")


def verify_offline_inventory(project, root):
    value = read_inventory_json(local_path(project, INVENTORY_PATH))
    fields = {"schema", "platform", "package", "version", "version_code", "file_count", "total_bytes", "files"}
    if (not isinstance(value, dict)
            or value.keys() != fields
            or type(value["schema"]) is not int or value["schema"] != 1 or value["platform"] != "android"
            or value["package"] != PACKAGE or value["version"] != VERSION
            or type(value["version_code"]) is not int or value["version_code"] != VERSION_CODE):
        raise ImportError(f"Expected the tracked {PACKAGE} {RELEASE} inventory")
    entries = value["files"]
    if (not isinstance(entries, list) or len(entries) > MAX_FILES or type(value["file_count"]) is not int
            or value["file_count"] != len(entries)):
        raise ImportError("Tracked inventory has an invalid file count")

    digests = {}
    for entry in entries:
        if (not isinstance(entry, dict) or entry.keys() != {"path", "bytes", "sha256"}
                or not isinstance(entry["path"], str) or not entry["path"].startswith(PAYLOAD_PATH + "/")):
            raise ImportError("Tracked inventory has an invalid file record")
        relative = entry["path"].removeprefix(PAYLOAD_PATH + "/")
        if relative in digests:
            raise ImportError(f"Duplicate tracked path: {relative!r}")
        digests[relative] = read_digest(relative, entry)
    check_installed_paths(digests)
    total = sum(digest.size for digest in digests.values())
    if type(value["total_bytes"]) is not int or value["total_bytes"] != total:
        raise ImportError("Tracked inventory has an invalid total byte count")
    verify_local_payload(root, digests)
    print(f"Verified {len(digests)} local files ({total} bytes) against {INVENTORY_PATH}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb", help="path to the Android platform-tools adb executable")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Downloads project root")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-only", action="store_true", help="verify existing host files against the connected device")
    mode.add_argument("--offline-inventory", action="store_true", help=f"recheck a completed local receipt without ADB and write {INVENTORY_PATH}")
    mode.add_argument("--verify-inventory", action="store_true", help=f"verify local files against {INVENTORY_PATH} without a device or receipt")
    parser.add_argument("--timeout", type=int, default=900, help="timeout for one ADB command, in seconds")
    parser.add_argument("--retries", type=int, default=2, help="additional tries for a pull batch")
    args = parser.parse_args()
    if args.timeout < 1 or not 0 <= args.retries <= 10:
        parser.error("provide a positive timeout and zero to ten retries")

    try:
        project = args.root.resolve()
        root = local_path(project, PAYLOAD_PATH)
        if args.offline_inventory:
            create_offline_inventory(project, root)
            return 0
        if args.verify_inventory:
            verify_offline_inventory(project, root)
            return 0
        device = Device(args.adb, args.timeout)
        device.check_version()
        files = device.sources()
        digests = {}
        for start in range(0, len(files), MAX_BATCH_FILES):
            batch = files[start:start + MAX_BATCH_FILES]
            digests.update(device.fingerprint(batch))
            print(f"Fingerprinted {len(digests)}/{len(files)} device files", flush=True)
        missing = [file for file in files if not matches(local_path(root, file.relative), digests[file])]
        print(f"Verified {len(files) - len(missing)}/{len(files)} existing host files", flush=True)
        if not args.verify_only:
            remaining = set(missing)
            for directory, batch in batches(missing, digests):
                pull_batch(device, root, directory, batch, digests, args.retries)
                remaining.difference_update(batch)
                print(f"Verified {len(files) - len(remaining)}/{len(files)} host files", flush=True)
            missing = remaining
        device.check_version()
        receipt = save_receipt(root, files, digests, set(missing))
        print(f"Receipt {receipt}")
        return 1 if missing else 0
    except (ImportError, OSError, UnicodeError) as failure:
        print(f"Import stopped: {failure}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
