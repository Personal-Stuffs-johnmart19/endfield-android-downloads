#!/usr/bin/env python3
"""Export VFS blocks, chunks, and index files bundled in a local Endfield APK."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import zipfile
import zlib

FORMAT = "endfield-apk-bundled-vfs-v1"
INVENTORY_NAME = "bundled-vfs-inventory.json"
INDEX_ENTRIES = {"assets/index_initial.json", "assets/index_main.json"}
VFS_ENTRY = re.compile(r"assets/VFS/([0-9a-fA-F]{8})/([^/]+\.(?:blc|chk))")
WINDOWS_DEVICE = re.compile(r"(?i:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])")
SHA256 = re.compile(r"[a-f0-9]{64}")
CHUNK_SIZE = 1024 * 1024


class ExportError(Exception):
    pass


def selected_members(archive):
    entries = {}
    buckets = {}
    for member in archive.infolist():
        entry = member.filename
        vfs = VFS_ENTRY.fullmatch(entry)
        if not vfs and entry not in INDEX_ENTRIES:
            continue
        if member.orig_filename != entry:
            raise ExportError(f"Noncanonical ZIP resource name {member.orig_filename!r}")
        if vfs:
            bucket, name = vfs.groups()
            if re.search(r'[<>:"\\|?*\x00-\x1f\x7f]', name) or WINDOWS_DEVICE.fullmatch(name.split(".", 1)[0].rstrip()):
                raise ExportError(f"Unsafe APK resource name {entry!r}")
            if buckets.setdefault(bucket.casefold(), bucket) != bucket:
                raise ExportError(f"Case-conflicting VFS directory {bucket!r}")
        mode = stat.S_IFMT(member.external_attr >> 16) if member.create_system == 3 else 0
        if mode not in (0, stat.S_IFREG) or member.external_attr & 0x10:
            raise ExportError(f"APK resource is not a regular file: {entry!r}")
        relative = entry.removeprefix("assets/")
        key = relative.casefold()
        if key in entries:
            raise ExportError(f"Duplicate or case-conflicting APK resource {relative!r}")
        entries[key] = (relative, member)
    if not entries:
        raise ExportError("APK contains no supported VFS blocks, chunks, or indices")
    return sorted(entries.values())


def local_path(root, relative, create=False):
    path = root
    parts = relative.split("/")
    for index, part in enumerate(parts):
        path = path / part
        final = index == len(parts) - 1
        if create and not final:
            path.mkdir(exist_ok=True)
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        regular = stat.S_ISREG(info.st_mode) if final else stat.S_ISDIR(info.st_mode)
        if not regular or reparse:
            raise ExportError(f"Resource destination is redirected or has the wrong type: {path}")
    return path


def fingerprint(stream, target=None):
    digest = hashlib.sha256()
    crc = 0
    size = 0
    while chunk := stream.read(CHUNK_SIZE):
        size += len(chunk)
        digest.update(chunk)
        crc = zlib.crc32(chunk, crc)
        if target is not None:
            target.write(chunk)
    return size, digest.hexdigest(), f"{crc:08x}"


@contextmanager
def atomic_output(path):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".bundled-vfs-", delete=False) as stream:
            temporary = Path(stream.name)
            yield stream
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_receipt(path, apk):
    if not path.is_file():
        return {}
    receipt = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(receipt, dict) or receipt.get("format") != FORMAT:
        raise ExportError(f"Unrecognized inventory format: {path}")
    if receipt.get("apk") != apk:
        return {}
    rows = receipt.get("files")
    if not isinstance(rows, list):
        raise ExportError(f"Inventory is missing its file records: {path}")
    expected = {}
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("path"), str)
            or not isinstance(row.get("sha256"), str)
            or SHA256.fullmatch(row["sha256"]) is None
            or row["path"] in expected
        ):
            raise ExportError(f"Inventory contains an invalid file record: {path}")
        expected[row["path"]] = row
    return expected


def archive_fingerprint(source):
    sha256 = hashlib.sha256()
    size = 0
    while chunk := source.read(CHUNK_SIZE):
        sha256.update(chunk)
        size += len(chunk)
    source.seek(0)
    return {"bytes": size, "sha256": sha256.hexdigest()}


def export(args):
    apk_path = args.apk.resolve(strict=True)
    output = args.output.resolve()
    requested_inventory = args.inventory or output / INVENTORY_NAME
    inventory = local_path(requested_inventory.parent.resolve(), requested_inventory.name)

    with apk_path.open("rb") as source:
        apk = archive_fingerprint(source)
        if args.apk_sha256 is not None and args.apk_sha256 != apk["sha256"]:
            raise ExportError("APK SHA-256 does not match the expected value")
        with zipfile.ZipFile(source) as archive:
            selected = selected_members(archive)
            outputs = {(output / path).as_posix().casefold() for path, _ in selected}
            inventory_key = inventory.as_posix().casefold()
            apk_key = apk_path.as_posix().casefold()
            if inventory_key == apk_key or any(
                path == inventory_key or path.startswith(inventory_key + "/") or inventory_key.startswith(path + "/")
                for path in outputs
            ):
                raise ExportError("Inventory conflicts with the APK or an output resource")
            if apk_key in outputs:
                raise ExportError("Resource output would replace the APK")
            prior = read_receipt(inventory, apk)
            if args.verify_only and set(prior) != {relative for relative, _ in selected}:
                raise ExportError("Verification requires an inventory for this APK with all selected resources")
            if not args.verify_only:
                output.mkdir(parents=True, exist_ok=True)
                inventory.parent.mkdir(parents=True, exist_ok=True)

            rows = []
            exported = 0
            for relative, member in selected:
                path = local_path(output, relative, create=not args.verify_only)
                record = {
                    "path": relative,
                    "apk_entry": member.filename,
                    "bytes": member.file_size,
                    "zip_crc32": f"{member.CRC:08x}",
                }
                previous = prior.get(relative, {})
                sha256 = previous.get("sha256")
                if sha256 and {**record, "sha256": sha256} == previous and path.is_file() and path.stat().st_size == member.file_size:
                    with path.open("rb") as stream:
                        measured = fingerprint(stream)
                    if measured == (member.file_size, sha256, record["zip_crc32"]):
                        rows.append(previous)
                        continue
                if args.verify_only:
                    raise ExportError(f"Resource failed verification: {relative!r}")

                with archive.open(member) as stream, atomic_output(path) as target:
                    size, sha256, crc32 = fingerprint(stream, target)
                    if size != member.file_size or crc32 != record["zip_crc32"]:
                        raise ExportError(f"ZIP size or CRC mismatch: {member.filename!r}")
                rows.append({**record, "sha256": sha256})
                exported += 1

    if not args.verify_only:
        receipt = {"format": FORMAT, "apk": apk, "files": rows}
        with atomic_output(inventory) as stream:
            stream.write((json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    size = sum(row["bytes"] for row in rows)
    print(f"Exported {exported} files, verified {len(rows) - exported} existing files ({size:,} total bytes).")
    print(f"Inventory {inventory}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--inventory", type=Path, help=f"Defaults to {INVENTORY_NAME} under --output.")
    parser.add_argument("--apk-sha256", type=str.lower, help="Require the supplied archive SHA-256.")
    parser.add_argument("--verify-only", action="store_true", help="Check existing resources against the inventory.")
    args = parser.parse_args()
    if args.apk_sha256 is not None and SHA256.fullmatch(args.apk_sha256) is None:
        parser.error("--apk-sha256 must be a 64-digit hexadecimal SHA-256")
    try:
        export(args)
    except (ExportError, OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
