#!/usr/bin/env python3
"""
Log Normalization Demo
Usage:
    python demo_normalization.py <log_file>
    python demo_normalization.py log/test_nginx_owasp.log
    python demo_normalization.py log/test_apache_body.log
"""

import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from detection import DetectionEngine, TimestampNormalizer


def main():
    if len(sys.argv) < 2:
        print("Usage: python demo_normalization.py <log_file>")
        print("Examples:")
        print("  python demo_normalization.py log/test_nginx_owasp.log")
        print("  python demo_normalization.py log/test_apache_body.log")
        print("  python demo_normalization.py log/Web_server.log")
        sys.exit(1)

    log_path = sys.argv[1]

    if not os.path.exists(log_path):
        print(f"Error: file not found: {log_path}")
        sys.exit(1)

    engine = DetectionEngine()
    total = 0
    parsed_count = 0
    failed = 0

    print(f"File: {log_path}")
    print(f"{'='*70}")

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue

            total += 1

            parsed = engine.parse_access_log_line(line)
            if not parsed:
                failed += 1
                print(f"\n[FAILED TO PARSE]")
                print(f"  RAW: {line[:100]}")
                continue

            parsed_count += 1
            normalized = engine.normalize_parsed_log(parsed)

            print(f"\n--- Line {total} ---")
            print(f"  RAW:       {line[:120]}")
            print(f"  FORMAT:    {parsed.log_format}")
            print(f"  PARSED:")
            print(f"    IP:       {parsed.remote_host}")
            print(f"    Time:     {parsed.timestamp}")
            print(f"    Method:   {parsed.method}")
            print(f"    Path:     {parsed.request_target}")
            print(f"    Protocol: {parsed.protocol}")
            print(f"    Status:   {parsed.status_code}")
            print(f"    Bytes:    {parsed.bytes_sent}")
            print(f"  NORMALIZED JSON:")
            for k, v in normalized.items():
                if isinstance(v, bool):
                    print(f"    {k}: {json.dumps(v)}")
                elif isinstance(v, int):
                    print(f"    {k}: {v}")
                else:
                    print(f"    {k}: {json.dumps(v)}")

    print(f"\n{'='*70}")
    print(f"Summary: {total} lines, {parsed_count} parsed, {failed} failed")


if __name__ == "__main__":
    main()