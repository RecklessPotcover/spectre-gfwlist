import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from convert import build_artifacts, decode_upstream, sha256, validate_rules


def encoded_list(*rules):
    header = "[AutoProxy 0.2.9]\n"
    body = "! Last Modified: Fri, 04 Dec 2026 09:44:13 +0000\n\n"
    body += "\n".join(rules) + "\n"
    normalized = re.sub(r"\n+", "\n", header + body).encode()
    digest = hashlib.md5(normalized, usedforsecurity=False).digest()
    checksum = base64.b64encode(digest).decode().rstrip("=")
    return base64.encodebytes(f"{header}! Checksum: {checksum}\n{body}".encode())


class ConverterTests(unittest.TestCase):
    def test_deduplicates_and_keeps_exception_priority(self):
        artifacts = build_artifacts(
            encoded_list(
                "||z.example^", "||Z.Example", "||z.example^",
                "||a.example^", "@@||a.example^", "@@||direct.z.example^",
                "|http://b.example/", "www.example", "! A comment",
            ),
            "2026-12-06T01:17:00+00:00",
        )
        self.assertEqual(
            artifacts["spectre-rules.txt"].decode().splitlines(),
            [
                "DOMAIN-SUFFIX,a.example,DIRECT",
                "DOMAIN-SUFFIX,direct.z.example,DIRECT",
                "DOMAIN,b.example,PROXY",
                "DOMAIN,www.example,PROXY",
                "DOMAIN-SUFFIX,z.example,PROXY",
                "FINAL,DIRECT",
            ],
        )
        status = json.loads(artifacts["status.json"])
        self.assertEqual(status["upstream_last_modified"], "2026-12-04T09:44:13+00:00")
        self.assertEqual(status["checked_at"], "2026-12-06T01:17:00+00:00")
        self.assertEqual(status["rules_sha256"], sha256(artifacts["spectre-rules.txt"]))
        self.assertEqual(status["upstream_sha256"], sha256(artifacts["upstream-list.txt"]))
        self.assertEqual(status["counts"], {
            "direct": 2, "proxy": 3, "final": 1, "total": 6, "skipped": 0, "approximated": 3,
        })
        self.assertEqual([item["reason"] for item in status["approximated"]], [
            "implicit_hostname_boundary", "url_scheme_not_supported",
            "unanchored_pattern_restricted_to_exact_hostname",
        ])

    def test_skips_rules_that_cannot_safely_become_host_rules(self):
        rejected = {
            "@@/^https?:.*foo/": "regular_expression",
            "|https://b.example/a": "url_path_or_unsupported_anchor",
            "||b.example^$example": "rule_options",
            "@@||*.example.com": "wildcard",
            "|http://192.0.2.1/": "ip_address",
            "|https://[2001:db8::1]/": "ip_address",
            "||com": "invalid_hostname_or_unsupported_authority",
            "||user@b.example": "invalid_hostname_or_unsupported_authority",
            "|https://b.example:443/": "invalid_hostname_or_unsupported_authority",
        }
        artifacts = build_artifacts(encoded_list(*rejected, "||valid.example^"), "now")
        self.assertEqual(artifacts["spectre-rules.txt"], b"DOMAIN-SUFFIX,valid.example,PROXY\nFINAL,DIRECT\n")
        status = json.loads(artifacts["status.json"])
        self.assertEqual({item["rule"]: item["reason"] for item in status["skipped"]}, rejected)
        self.assertEqual(status["skipped"][0]["line"], 5)

    def test_rejects_damaged_upstream(self):
        corrupted = base64.b64decode(encoded_list("||example.org")).replace(b".org", b".net")
        for invalid in (b"<html>", base64.b64encode(b"no header"), base64.b64encode(corrupted)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                decode_upstream(invalid)

    def test_rejects_invalid_subscription(self):
        for invalid in (
            b"FINAL,DIRECT\n",
            b"||example.org\nFINAL,DIRECT\n",
            b"DOMAIN,192.0.2.1,PROXY\nFINAL,DIRECT\n",
            b"DOMAIN,example.org,PROXY\nDOMAIN,a.example.org,DIRECT\nFINAL,DIRECT\n",
            b"DOMAIN,example.org,PROXY\nDOMAIN,example.org,PROXY\nFINAL,DIRECT\n",
            b"DOMAIN,example.org,PROXY\nFINAL,PROXY\n",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_rules(invalid)

    def test_failed_update_preserves_snapshot(self):
        script = Path(__file__).resolve().parents[1] / "convert.py"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            source = output / "input.txt"
            source.write_bytes(encoded_list("||valid.example^"))
            command = [sys.executable, str(script), "--output-dir", directory]
            subprocess.run([*command, "--input", str(source)], check=True)
            subprocess.run([*command, "--check"], check=True)
            before = {p.name: p.read_bytes() for p in output.iterdir() if p != source}

            source.write_bytes(b"network error")
            result = subprocess.run([*command, "--input", str(source)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual({p.name: p.read_bytes() for p in output.iterdir() if p != source}, before)


if __name__ == "__main__":
    unittest.main()
