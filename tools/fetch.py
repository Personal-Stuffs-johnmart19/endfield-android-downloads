#!/usr/bin/env python3
"""Fetch and verify public HTTPS resources described by a local JSON plan."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import tempfile
import time
from urllib.parse import urljoin, urlsplit

RECEIPT_NAME = ".download-receipts.json"
WINDOWS_DEVICES = {"CON", "CONIN$", "CONOUT$", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
}
TRANSIENT_STATUS = {408, 425, 429, 500, 502, 503, 504}
REDIRECT_STATUS = {301, 302, 303, 307, 308}
CHUNK_SIZE = 1024 * 1024


class DownloadError(Exception):
    pass


class RetryableError(DownloadError):
    pass


@dataclass(frozen=True)
class Resource:
    path: str
    url: str
    size: int | None
    sha256: str | None
    md5: str | None

    @property
    def source_key(self):
        metadata = json.dumps([self.url, self.size, self.sha256, self.md5])
        return hashlib.sha256(metadata.encode("ascii")).hexdigest()


def https_url(url):
    if not isinstance(url, str) or not re.fullmatch(r"[!-~]+", url) or "\\" in url:
        raise DownloadError("expected an ASCII HTTPS URL")

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise DownloadError("invalid HTTPS URL") from None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
        or port not in (None, 443)
    ):
        raise DownloadError("expected an HTTPS URL on port 443 without credentials or fragment")
    return parts


def valid_path(relative, by_case):
    if not isinstance(relative, str):
        raise DownloadError("expected a relative file path")
    parts = relative.split("/")
    for index, part in enumerate(parts):
        folded = part.casefold()
        if (
            not re.fullmatch(r"[ -~]+", part)
            or re.search(r'[<>:"\\|?*]', part)
            or part.endswith((" ", "."))
            or part.split(".", 1)[0].rstrip().upper() in WINDOWS_DEVICES
            or folded in {".git", RECEIPT_NAME}
        ):
            raise DownloadError(f"unsafe destination {relative!r}")
        prefix = "/".join(parts[: index + 1])
        key = prefix.casefold()
        is_file = index == len(parts) - 1
        previous = by_case.setdefault(key, (prefix, is_file))
        if (prefix, is_file) != previous:
            raise DownloadError(f"conflicting destinations {prefix!r} and {previous[0]!r}")


def read_digest(entry, key, digits):
    value = entry.get(key)
    if value is not None and (
        not isinstance(value, str) or not re.fullmatch(rf"[0-9a-fA-F]{{{digits}}}", value)
    ):
        raise DownloadError(f"invalid {key}")
    return value.lower() if value is not None else None


def load_plan(path):
    plan = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(plan, dict) or not isinstance(plan.get("files"), list):
        raise DownloadError("expected a JSON object with a files array")

    resources = {}
    by_case = {}
    for index, entry in enumerate(plan["files"]):
        try:
            if not isinstance(entry, dict):
                raise DownloadError("expected a file object")
            relative = entry.get("path")
            valid_path(relative, by_case)
            if relative in resources:
                raise DownloadError(f"duplicate destination {relative!r}")
            url = entry.get("url")
            https_url(url)
            size = entry.get("bytes")
            if size is not None and (type(size) is not int or size < 0):
                raise DownloadError("expected a nonnegative integer for bytes")
            resources[relative] = Resource(
                relative, url, size, read_digest(entry, "sha256", 64), read_digest(entry, "md5", 32)
            )
        except DownloadError as error:
            raise DownloadError(f"files[{index}]: {error}") from None
    return list(resources.values())


def destination(root, relative, create=False):
    current = root
    parts = relative.split("/")
    for index, part in enumerate(parts):
        current = current / part
        is_file = index == len(parts) - 1
        if create and not is_file:
            current.mkdir(exist_ok=True)
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        valid_type = stat.S_ISREG(info.st_mode) if is_file else stat.S_ISDIR(info.st_mode)
        if reparse or not valid_type:
            raise DownloadError(f"destination is not a regular file or directory: {current}")
    return current


def connect_public(address, timeout, source_address):
    last_error = None
    for family, kind, proto, _, peer in socket.getaddrinfo(*address, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(peer[0])
        effective = getattr(ip, "ipv4_mapped", None) or ip
        if not effective.is_global or effective.is_multicast or effective.is_reserved:
            continue
        connection = socket.socket(family, kind, proto)
        try:
            connection.settimeout(min(timeout, 8))
            if source_address:
                connection.bind(source_address)
            connection.connect(peer)
            connection.settimeout(timeout)
            return connection
        except OSError as error:
            connection.close()
            last_error = error
    if last_error is not None:
        raise last_error
    raise DownloadError("HTTPS host has no public IP address")


class PublicHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, context):
        super().__init__(hostname, port=443, timeout=45, context=context)
        # HTTPSConnection still uses the original hostname for TLS verification and SNI.
        self._create_connection = connect_public


def transfer(stream, output=None, limit=None, use_md5=False):
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False) if use_md5 else None
    size = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        size += len(chunk)
        if limit is not None and size > limit:
            raise DownloadError(f"response exceeds expected size ({limit} bytes)")
        sha256.update(chunk)
        if md5 is not None:
            md5.update(chunk)
        if output is not None:
            output.write(chunk)
    return size, sha256.hexdigest(), md5.hexdigest() if md5 is not None else None


def download(resource, output, context, expected_size):
    url = resource.url
    for _ in range(6):
        parts = https_url(url)
        request = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        with closing(PublicHTTPSConnection(parts.hostname, context)) as connection:
            try:
                connection.request("GET", request, headers={"Accept-Encoding": "identity"})
                response = connection.getresponse()
                if response.status in REDIRECT_STATUS:
                    location = response.getheader("Location")
                    if not location:
                        raise DownloadError("redirect has no Location header")
                    url = urljoin(url, location)
                    continue
                if response.status in TRANSIENT_STATUS:
                    raise RetryableError(f"HTTP {response.status}")
                if response.status != 200:
                    raise DownloadError(f"HTTP {response.status}")
                if response.getheader("Content-Encoding", "identity").lower() != "identity":
                    raise DownloadError("unexpected HTTP content encoding")
                length = response.getheader("Content-Length")
                if length is not None:
                    if not re.fullmatch(r"[0-9]+", length):
                        raise DownloadError("invalid HTTP Content-Length")
                    length = int(length)
                    if expected_size is not None and length != expected_size:
                        raise DownloadError(f"HTTP size {length} does not match expected {expected_size}")
                limit = expected_size if expected_size is not None else length
                measured = transfer(response, output, limit, resource.md5 is not None)
                if length is not None and measured[0] != length:
                    raise RetryableError(f"response interrupted at {measured[0]} of {length} bytes")
                return measured
            except ssl.SSLCertVerificationError:
                raise DownloadError("HTTPS certificate verification failed") from None
            except (http.client.HTTPException, TimeoutError, ConnectionError, socket.gaierror, ssl.SSLEOFError) as error:
                raise RetryableError(f"network transfer interrupted ({type(error).__name__})") from None
    raise DownloadError("too many HTTPS redirects")


def matches(measured, expected_size, expected_sha256, expected_md5):
    size, sha256, md5 = measured
    if expected_size is not None and size != expected_size:
        raise DownloadError(f"size {size} does not match expected {expected_size}")
    if expected_sha256 is not None and sha256 != expected_sha256:
        raise DownloadError("SHA-256 mismatch")
    if expected_md5 is not None and md5 != expected_md5:
        raise DownloadError("MD5 mismatch")


def process(resource, root, receipt, context, verify_only):
    path = destination(root, resource.path, create=not verify_only)
    source_key = resource.source_key
    if not isinstance(receipt, dict) or receipt.get("source_key") != source_key:
        receipt = {}
    if receipt and (
        type(receipt.get("bytes")) is not int or receipt["bytes"] < 0 or read_digest(receipt, "sha256", 64) is None
    ):
        raise DownloadError("invalid transfer receipt")
    expected_size = resource.size if resource.size is not None else receipt.get("bytes")
    expected_sha256 = resource.sha256 or receipt.get("sha256")
    can_verify = expected_sha256 is not None or resource.md5 is not None

    if path.is_file() and can_verify:
        with path.open("rb") as stream:
            measured = transfer(stream, use_md5=resource.md5 is not None)
        try:
            matches(measured, expected_size, expected_sha256, resource.md5)
        except DownloadError:
            if verify_only:
                raise
        else:
            return "verified", {"source_key": source_key, "bytes": measured[0], "sha256": measured[1]}
    if verify_only:
        raise DownloadError("no expected digest or transfer receipt" if path.is_file() else "file is missing")

    temporary = None
    try:
        for attempt in range(4):
            try:
                with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".download-", delete=False) as output:
                    temporary = Path(output.name)
                    measured = download(resource, output, context, expected_size)
                matches(measured, expected_size, expected_sha256, resource.md5)
                os.replace(temporary, destination(root, resource.path))
                return "downloaded", {"source_key": source_key, "bytes": measured[0], "sha256": measured[1]}
            except RetryableError:
                if attempt == 3:
                    raise
                temporary.unlink(missing_ok=True)
                temporary = None
                time.sleep(2 ** attempt)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def save_receipts(path, receipts):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".receipts-", delete=False) as output:
            temporary = Path(output.name)
            output.write((json.dumps(receipts, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def run(args):
    resources = load_plan(args.plan)
    root = args.root.resolve()
    if not args.verify_only:
        root.mkdir(parents=True, exist_ok=True)
    receipt_path = destination(root, RECEIPT_NAME)
    receipts = json.loads(receipt_path.read_text(encoding="utf-8")) if receipt_path.exists() else {}
    if not isinstance(receipts, dict):
        raise DownloadError(f"invalid receipt file {receipt_path}")
    counts = {"downloaded": 0, "verified": 0, "failed": 0}
    bytes_downloaded = 0
    unwritten = 0
    context = None if args.verify_only else ssl.create_default_context()
    try:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            work = {
                pool.submit(process, resource, root, receipts.get(resource.path), context, args.verify_only): resource.path
                for resource in resources
            }
            for future in as_completed(work):
                relative = work[future]
                try:
                    status, receipt = future.result()
                except (DownloadError, OSError) as error:
                    counts["failed"] += 1
                    print(f"Failed {relative}: {error}", file=sys.stderr)
                    continue
                counts[status] += 1
                if status == "downloaded":
                    bytes_downloaded += receipt["bytes"]
                if not args.verify_only and receipts.get(relative) != receipt:
                    receipts[relative] = receipt
                    unwritten += 1
                    if unwritten == 16:
                        save_receipts(receipt_path, receipts)
                        unwritten = 0
    finally:
        if unwritten:
            save_receipts(receipt_path, receipts)
    print(
        f"Downloaded {counts['downloaded']} files ({bytes_downloaded:,} bytes), "
        f"verified {counts['verified']} existing files, failed {counts['failed']}."
    )
    return int(counts["failed"] != 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 17), metavar="1-16")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing files with no network requests.")
    args = parser.parse_args()
    try:
        return run(args)
    except (DownloadError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
