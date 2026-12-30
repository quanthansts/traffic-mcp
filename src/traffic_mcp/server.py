import json
import os
import re
from collections import defaultdict

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("traffic-mcp")

LOG_FILE = os.environ.get("TRAFFIC_LOG_FILE", "traffic.jsonl")


def _load():
    records = []
    if not os.path.exists(LOG_FILE):
        return records
    with open(LOG_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _normalize_path(path: str) -> str:
    path = re.sub(r"/[0-9a-fA-F-]{8,}", "/{id}", path)
    path = re.sub(r"/\d+", "/{id}", path)
    return path


@mcp.tool()
def list_endpoints() -> list[dict]:
    """List distinct endpoint patterns seen in captured traffic, with method and hit count."""
    records = _load()
    seen = defaultdict(int)
    for r in records:
        from urllib.parse import urlparse
        path = urlparse(r["url"]).path
        pattern = _normalize_path(path)
        key = (r["method"], pattern)
        seen[key] += 1
    return [
        {"method": m, "path_pattern": p, "hits": c}
        for (m, p), c in sorted(seen.items(), key=lambda x: -x[1])
    ]


@mcp.tool()
def get_traffic(path_substring: str, limit: int = 5) -> list[dict]:
    """Return up to `limit` captured request/response records whose URL contains path_substring."""
    records = _load()
    matches = [r for r in records if path_substring in r["url"]]
    return matches[:limit]


@mcp.tool()
def search(keyword: str, limit: int = 10) -> list[dict]:
    """Search captured traffic for a keyword in URL, request body, or response body."""
    records = _load()
    hits = []
    for r in records:
        haystack = r["url"] + r.get("request_body", "") + r.get("response_body", "")
        if keyword.lower() in haystack.lower():
            hits.append(r)
        if len(hits) >= limit:
            break
    return hits


def main():
    mcp.run()


if __name__ == "__main__":
    main()
