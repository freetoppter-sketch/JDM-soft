"""Static sanity checks for the JDM Soft UI (icon sprite + static IDs)."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
js = (ROOT / "jdmsoft" / "ui" / "app.js").read_text(encoding="utf-8")
html_text = (ROOT / "jdmsoft" / "ui" / "index.html").read_text(encoding="utf-8")

used = sorted(set(re.findall(r"icon\('([^']+)'", js)))
have = set(re.findall(r'id="i-([^"]+)"', html_text))
missing = [name for name in used if name not in have]
print("icons used:", ", ".join(used))
print("icons missing:", ", ".join(missing) or "none")

ids = sorted(set(re.findall(r"\$\('#([A-Za-z0-9_-]+)'\)", js)))
print("static ids used:", ", ".join(ids))
html_ids = set(re.findall(r'id="([^"]+)"', html_text))
# IDs created dynamically by app.js are fine; only report ids that look global.
global_ids = [item for item in ids if item in {
    "pageTitle", "pageSubtitle", "chipMonitor", "chipDefender", "sideStatus",
    "navScanBadge", "navQuarantineBadge", "refreshBtn", "toasts", "modalRoot", "view",
}]
print("missing global ids:", ", ".join(item for item in global_ids if item not in html_ids) or "none")

for marker in ("__PART", "TODO", "FIXME"):
    if marker in js:
        print("WARNING leftover marker:", marker)

print("js lines:", len(js.splitlines()), "css chars:", len((ROOT / "jdmsoft" / "ui" / "style.css").read_text(encoding="utf-8")))
