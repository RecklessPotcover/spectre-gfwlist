"""Generate a Spectre subscription from the official AutoProxy list."""

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import re
import tempfile
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import Request, urlopen

UPSTREAM_URL = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"
LICENSE_NAME = "GFWLIST-LICENSE.txt"
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024
FINAL_RULE = "FINAL,DIRECT"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
ROOT_URL = re.compile(r"\|https?://([^/]+)/?", re.IGNORECASE | re.ASCII)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def decode_upstream(encoded):
    """Verify the AutoProxy checksum with its original MD5 normalization."""
    try:
        decoded = base64.b64decode(b"".join(encoded.split()), validate=True)
        source = decoded.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except (binascii.Error, UnicodeError) as error:
        raise ValueError("Expected a Base64-encoded UTF-8 GFWList") from error

    lines = source.split("\n")
    if not re.fullmatch(r"\[AutoProxy [0-9.]+\]", lines[0]):
        raise ValueError("Missing AutoProxy header")

    checksums = re.findall(r"^! Checksum:[ \t]*([A-Za-z0-9+/]{22})={0,2}$", source, re.M)
    if len(checksums) != 1:
        raise ValueError("Expected one valid upstream checksum")
    payload = re.sub(r"^! Checksum:[^\n]*\n", "", source, flags=re.M)
    payload = re.sub(r"\n+", "\n", payload).encode("utf-8")
    digest = hashlib.md5(payload, usedforsecurity=False).digest()
    actual = base64.b64encode(digest).decode("ascii").rstrip("=")
    if actual != checksums[0]:
        raise ValueError("Upstream AutoProxy checksum mismatch")

    modified = re.findall(r"^! Last Modified:[ \t]*(.+)$", source, re.M)
    if len(modified) != 1:
        raise ValueError("Expected one upstream modification time")
    timestamp = parsedate_to_datetime(modified[0])
    if timestamp.tzinfo is None:
        raise ValueError("Upstream modification time has no timezone")
    return lines, timestamp.astimezone(timezone.utc).isoformat(), actual


def valid_domain(domain):
    labels = domain.split(".")
    return (
        len(domain) <= 253
        and len(labels) >= 2
        and any(letter in "abcdefghijklmnopqrstuvwxyz" for letter in labels[-1])
        and all(LABEL.fullmatch(label) for label in labels)
    )


def classify(pattern):
    """Return a rule type, hostname, and reason, or a skip reason."""
    if pattern.startswith("/"):
        return None, None, "regular_expression"
    if "$" in pattern:
        return None, None, "rule_options"
    if "*" in pattern:
        return None, None, "wildcard"

    if pattern.startswith("||"):
        kind = "DOMAIN-SUFFIX"
        host = pattern[2:]
        reason = "implicit_hostname_boundary"
        if host.endswith("^"):
            host = host[:-1]
            reason = None
    elif match := ROOT_URL.fullmatch(pattern):
        kind = "DOMAIN"
        host = match[1]
        reason = "url_scheme_not_supported"
    elif pattern.startswith(("|", ".")) or any(char in pattern for char in "/^"):
        return None, None, "url_path_or_unsupported_anchor"
    else:
        kind = "DOMAIN"
        host = pattern
        reason = "unanchored_pattern_restricted_to_exact_hostname"

    host = host.lower()
    try:
        ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        pass
    else:
        return None, None, "ip_address"

    if not valid_domain(host):
        return None, None, "invalid_hostname_or_unsupported_authority"
    return kind, host, reason


def convert_rules(lines):
    direct, proxy = set(), set()
    skipped, approximated = [], []
    for number, raw in enumerate(lines[1:], start=2):
        raw = raw.strip()
        if not raw or raw.startswith("!"):
            continue
        exception = raw.startswith("@@")
        kind, host, reason = classify(raw.removeprefix("@@"))
        entry = {"line": number, "rule": raw, "reason": reason}
        if kind is None:
            skipped.append(entry)
            continue
        action = "DIRECT" if exception else "PROXY"
        output = f"{kind},{host},{action}"
        if reason:
            approximated.append({**entry, "output": output})
        (direct if exception else proxy).add((kind, host))

    # The same selector can occur in both groups. The exception wins.
    proxy.difference_update(direct)
    rules = [
        f"{kind},{host},{action}"
        for action, group in (("DIRECT", direct), ("PROXY", proxy))
        for kind, host in sorted(group, key=lambda rule: (rule[1], rule[0]))
    ]
    rules.append(FINAL_RULE)
    counts = {
        "direct": len(direct),
        "proxy": len(proxy),
        "final": 1,
        "total": len(rules),
        "skipped": len(skipped),
        "approximated": len(approximated),
    }
    return ("\n".join(rules) + "\n").encode("ascii"), counts, skipped, approximated


def validate_rules(content):
    if not content.endswith(b"\n"):
        raise ValueError("Expected a trailing newline")
    rows = content.decode("ascii").split("\n")[:-1]
    if rows[-1] != FINAL_RULE:
        raise ValueError("Expected FINAL,DIRECT on the last line")
    if len(rows) != len(set(rows)):
        raise ValueError("Duplicate output rule")
    seen_proxy = False
    for row in rows[:-1]:
        kind, host, action = row.split(",")
        if kind not in {"DOMAIN", "DOMAIN-SUFFIX"} or not valid_domain(host):
            raise ValueError(f"Invalid rule: {row}")
        if action not in {"DIRECT", "PROXY"} or (seen_proxy and action == "DIRECT"):
            raise ValueError(f"Invalid policy or rule order: {row}")
        seen_proxy = seen_proxy or action == "PROXY"
    if not seen_proxy:
        raise ValueError("The subscription contains no proxy rules")


def build_artifacts(upstream, checked_at):
    lines, modified_at, checksum = decode_upstream(upstream)
    rules, counts, skipped, approximated = convert_rules(lines)
    validate_rules(rules)
    status = {
        "upstream_url": UPSTREAM_URL,
        "upstream_last_modified": modified_at,
        "checked_at": checked_at,
        "upstream_autoproxy_checksum": checksum,
        "upstream_sha256": sha256(upstream),
        "rules_sha256": sha256(rules),
        "counts": counts,
        "skipped": skipped,
        "approximated": approximated,
    }
    return {
        "upstream-list.txt": upstream,
        "spectre-rules.txt": rules,
        "status.json": (json.dumps(status, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    }


def download_upstream():
    request = Request(UPSTREAM_URL, headers={"User-Agent": "spectre-gfwlist"})
    with urlopen(request, timeout=30) as response:
        upstream = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(upstream) > MAX_DOWNLOAD_BYTES:
        raise ValueError("Upstream download exceeds the size limit")
    return upstream


def publish(output, artifacts):
    # Stage all writes before replacing any existing file. Git publishes them
    # together in one commit, after the workflow's independent consistency check.
    with tempfile.TemporaryDirectory(dir=output) as staging:
        staged = Path(staging)
        for name, data in artifacts.items():
            (staged / name).write_bytes(data)
        for name in artifacts:
            (staged / name).replace(output / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--input", type=Path, help="Generate from a saved official Base64 file")
    mode.add_argument("--check", action="store_true", help="Verify the three generated files offline")
    args = parser.parse_args()

    try:
        if args.check:
            output = args.output_dir
            status = json.loads((output / "status.json").read_bytes())
            expected = build_artifacts((output / "upstream-list.txt").read_bytes(), status["checked_at"])
            for name, data in expected.items():
                if (output / name).read_bytes() != data:
                    raise ValueError(f"{name} does not match the verified upstream snapshot")
            return

        data = args.input.read_bytes() if args.input else download_upstream()
        checked_at = datetime.now(timezone.utc).isoformat()
        publish(args.output_dir, build_artifacts(data, checked_at))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Update failed: {error}\n")


if __name__ == "__main__":
    main()
