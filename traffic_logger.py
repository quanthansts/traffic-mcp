import json
from datetime import datetime, timezone
from mitmproxy import http

LOG_FILE = "traffic.jsonl"
TARGET_HOSTS = ["github.com"]   # đổi thành domain target thật khi pentest
SKIP_CONTENT_TYPES = ("image/", "font/", "text/css", "javascript")

def response(flow: http.HTTPFlow) -> None:
    if not any(flow.request.pretty_host.endswith(h) for h in TARGET_HOSTS):
        return

    ctype = flow.response.headers.get("content-type", "") if flow.response else ""
    if any(s in ctype for s in SKIP_CONTENT_TYPES):
        return

    req_body = flow.request.get_text(strict=False) if flow.request.content else ""
    resp_body = flow.response.get_text(strict=False) if flow.response and flow.response.content else ""

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": flow.request.method,
        "url": flow.request.pretty_url,
        "request_headers": dict(flow.request.headers),
        "request_body": req_body[:5000],
        "status_code": flow.response.status_code if flow.response else None,
        "response_headers": dict(flow.response.headers) if flow.response else {},
        "response_body": resp_body[:5000],
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(record) + "\n")
