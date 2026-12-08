"""Safe, dependency-free HTML rendering for untrusted report text."""
from html import escape
import re


def render_report(markdown: str) -> str:
    # Escape all data before adding our own fixed markup.
    body = escape(markdown, quote=True)
    body = re.sub(r"^### (.+)$", r"<h3>\1</h3>", body, flags=re.M)
    body = re.sub(r"^## (.+)$", r"<h2>\1</h2>", body, flags=re.M)
    body = re.sub(r"^# (.+)$", r"<h1>\1</h1>", body, flags=re.M)
    body = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", body)
    body = re.sub(r"`(.+?)`", r"<code>\1</code>", body)
    body = body.replace("\n", "<br>\n")
    policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    style = (
        "body{font-family:monospace;background:#1e1e2e;color:#cdd6f4;"
        "padding:2rem;max-width:900px;margin:auto;overflow-wrap:anywhere}"
        "h1,h2,h3{color:#cba6f7}code{background:#313244;padding:2px 6px;}"
        "strong{color:#f38ba8}"
    )
    return (
        '<!doctype html><html lang="de"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        f"<title>Security Report</title><style>{style}</style></head>"
        f"<body>{body}</body></html>"
    )
