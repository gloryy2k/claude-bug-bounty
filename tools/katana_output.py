#!/usr/bin/env python3
"""Reduce katana JSONL to URL lines and response status evidence, without bodies/headers."""
import argparse
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit


def collect(stream, urls_path, status_path):
    urls_path, status_path = Path(urls_path), Path(status_path)
    urls_path.parent.mkdir(parents=True, exist_ok=True)
    status_path.parent.mkdir(parents=True, exist_ok=True)
    seen = set()
    with urls_path.open("w", encoding="utf-8") as urls, status_path.open("w", encoding="utf-8") as statuses:
        for line in stream:
            if isinstance(line, bytes):
                line = line.decode("utf-8", errors="replace")
            line = line.strip()
            try:
                row = json.loads(line)
            except ValueError:
                row = {"request": {"endpoint": line}} if line.startswith(("http://", "https://")) else {}
            if not isinstance(row, dict):
                continue
            request = row.get("request") or {}
            response = row.get("response") or {}
            if not isinstance(request, dict) or not isinstance(response, dict):
                continue
            url = request.get("endpoint")
            if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url):
                continue
            try:
                parsed = urlsplit(url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                    continue
                parsed.port
            except ValueError:
                continue
            if url not in seen:
                seen.add(url)
                urls.write(url + "\n")
            code = response.get("status_code")
            if type(code) is int and 100 <= code <= 599 and request.get("method", "GET").upper() in {"GET", "HEAD"}:
                statuses.write(json.dumps({"url": url, "status_code": code}, ensure_ascii=False) + "\n")
    return len(seen)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--urls", required=True)
    parser.add_argument("--statuses", required=True)
    args = parser.parse_args()
    collect(sys.stdin, args.urls, args.statuses)
