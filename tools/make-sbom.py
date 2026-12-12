#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM from Cargo.lock and app/build.gradle.kts (stdout). No network, no dependencies."""
import json, re, sys, os, datetime

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
comps = []

lock = os.path.join(root, "app/src/main/rust/Cargo.lock")
if os.path.exists(lock):
    for block in open(lock, encoding="utf-8").read().split("[[package]]")[1:]:
        name = re.search(r'name = "([^"]+)"', block)
        ver = re.search(r'version = "([^"]+)"', block)
        if not (name and ver) or name.group(1) == "payeshav":
            continue
        c = {"type": "library", "name": name.group(1), "version": ver.group(1),
             "purl": "pkg:cargo/%s@%s" % (name.group(1), ver.group(1))}
        chk = re.search(r'checksum = "([0-9a-f]{64})"', block)
        if chk:
            c["hashes"] = [{"alg": "SHA-256", "content": chk.group(1)}]
        comps.append(c)

gradle = os.path.join(root, "app/build.gradle.kts")
if os.path.exists(gradle):
    for m in re.finditer(r'(?:implementation|api|testImplementation)\("([^":]+):([^":]+):([^"]+)"\)', open(gradle, encoding="utf-8").read()):
        g, a, v = m.groups()
        comps.append({"type": "library", "group": g, "name": a, "version": v, "purl": "pkg:maven/%s/%s@%s" % (g, a, v)})

bom = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "component": {"type": "application", "name": "payesh", "bom-ref": "payesh"}},
    "components": comps,
}
json.dump(bom, sys.stdout, indent=1, ensure_ascii=False)
print()
