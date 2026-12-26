#!/usr/bin/env python3
"""Free, rule-based gate between build and signing. No AI, no API key.

usage: review_db.py <old av-db.json> <new av-db.json> <report.md>
exit 0 = publish, exit 1 = hold for a human
"""
import json, sys

SAFE_DOMAINS = """google.com googleapis.com gstatic.com android.com github.com githubusercontent.com
telegram.org t.me whatsapp.com whatsapp.net instagram.com youtube.com microsoft.com apple.com samsung.com
linkedin.com yahoo.com bing.com wikipedia.org anthropic.com claude.ai openai.com
shaparak.ir digikala.com aparat.com cafebazaar.ir myket.ir""".split()
SAFE_PACKAGES = {"app.payesh", "com.android.vending", "com.android.chrome", "com.google.android.gms",
                 "com.google.android.youtube", "com.whatsapp", "org.telegram.messenger",
                 "com.instagram.android", "com.farsitel.bazaar", "ir.mservices.market"}


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def review(old, new):
    """-> (problems, summary lines)"""
    bad, lines = [], []
    for key, floor in (("hashes", 3000), ("packages", 200), ("certs", 100), ("domains", 1000)):
        a, b = set(old.get(key) or {}), set(new.get(key) or {})
        added, removed = b - a, a - b
        lines.append("- %s: %d -> %d (+%d / -%d)" % (key, len(a), len(b), len(added), len(removed)))
        if not a:
            continue  # first publication of this list
        if len(removed) > max(20, len(a) // 10):
            bad.append("%s: %d records removed (more than 10%%)" % (key, len(removed)))
        if len(added) > max(floor, len(a) // 3):
            bad.append("%s: %d records added at once" % (key, len(added)))
    old_d = set(old.get("domains") or {})
    for d in sorted(set(new.get("domains") or {}) - old_d):
        if any(d == s or d.endswith("." + s) for s in SAFE_DOMAINS):
            bad.append("well-known domain would be blocked: " + d)
    for p in sorted(set(new.get("packages") or {}) - set(old.get("packages") or {})):
        if p in SAFE_PACKAGES:
            bad.append("well-known app would be flagged: " + p)
    gone = {r.get("id") for r in old.get("rules") or []} - {r.get("id") for r in new.get("rules") or []}
    if gone:
        bad.append("detection rules removed: " + ", ".join(sorted(map(str, gone))))
    return bad, lines


def main():
    old, new = load(sys.argv[1]), load(sys.argv[2])
    if not new:
        bad, lines = ["new database is missing or unreadable"], []
    else:
        bad, lines = review(old, new)
    text = "# AV database review: %s\n\n%s\n" % ("HELD" if bad else "APPROVED", "\n".join(lines))
    if bad:
        text += "\n## Problems\n" + "\n".join("- " + p for p in bad[:40]) + "\n"
    with open(sys.argv[3], "w", encoding="utf-8") as f:
        f.write(text)
    print(text)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
