#!/usr/bin/env python3
"""
Collect training data for the on-device model and append it (as features only, never the APKs) to a JSONL store.

  benign : random packages from the F-Droid repository (open-source apps, SHA-256 verified against the repo index)
  malware: Android samples listed by MalwareBazaar (abuse.ch). Needs ABUSECH_AUTH_KEY. Samples are only read as bytes inside a
           temp file that is deleted right away. NOTHING IS EVER EXECUTED.

  python3 ml/collect.py --store data/features.jsonl --benign 400 --malware 400

Be aware of the bias this creates: F-Droid apps have no Google/ad SDKs, so the model is only applied by the app to sideloaded APKs and
non-Play installs, where that mismatch matters least. Add more benign sources (e.g. AndroZoo) here if you have access.
"""
import argparse
import hashlib
import io
import json
import os
import random
import sys
import tempfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "av-db"))
import features  # noqa: E402
import vocab  # noqa: E402

UA = "payesh-ml-collector"
MAX_APK = 80_000_000


def http(url, data=None, headers=None, timeout=120, limit=MAX_APK + 1):
    req = urllib.request.Request(url, data=data, headers=dict({"User-Agent": UA}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        buf = r.read(limit)
        if len(buf) >= limit:
            raise IOError("too large")
        return buf


def load_seen(store):
    seen = set()
    if os.path.exists(store):
        for line in open(store, encoding="utf-8"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("vh") == vocab.VOCAB_HASH:
                seen.add(r["s"])
    return seen


def add(store, sha, y, src, path, fam=""):
    f = features.extract(path)
    if f is None:
        return False
    dex, man, num = f
    with open(store, "a", encoding="utf-8") as out:
        out.write(json.dumps({"s": sha, "y": y, "src": src, "f": fam, "vh": vocab.VOCAB_HASH, "t": int(time.time()),
                              "d": features.pack_bits(dex), "m": features.pack_bits(man), "n": num}) + "\n")
    return True


def collect_benign(store, seen, want, seed):
    idx = json.loads(http("https://f-droid.org/repo/index-v1.json", limit=400_000_000))
    cands = []
    for pkg, vers in idx.get("packages", {}).items():
        v = max(vers, key=lambda x: x.get("versionCode", 0))
        sha = (v.get("hash") or "").lower()
        if v.get("hashType") == "sha256" and len(sha) == 64 and sha not in seen and 0 < v.get("size", 0) < MAX_APK:
            cands.append((sha, v["apkName"]))
    random.Random(seed).shuffle(cands)
    ok = tried = 0
    for sha, name in cands:
        if ok >= want or tried >= want * 3:
            break
        tried += 1
        try:
            b = http("https://f-droid.org/repo/" + urllib.parse.quote(name))
        except Exception as e:
            print("benign download failed", name, str(e)[:80])
            continue
        if hashlib.sha256(b).hexdigest() != sha:
            print("hash mismatch, skipped", name)
            continue
        with tempfile.NamedTemporaryFile(suffix=".apk") as t:
            t.write(b)
            t.flush()
            if add(store, sha, 0, "fdroid", t.name):
                ok += 1
    print("benign added:", ok)
    return ok


def db_hashes():
    """Hashes already collected by the app's own threat database (branch av-db): thousands, with family names where known."""
    repo = os.environ.get("GITHUB_REPOSITORY", "iojh2021-oss/payesh")
    url = os.environ.get("AV_DB_URL", "https://raw.githubusercontent.com/%s/av-db/av-db.json" % repo)
    j = json.loads(http(url, limit=80_000_000))
    h = j.get("hashes", {})
    items = h.items() if isinstance(h, dict) else ((x, "") for x in h)
    return {k.lower(): (v if isinstance(v, str) else "") for k, v in items if isinstance(k, str) and len(k) == 64}


def mb_hashes(key):
    """{sha256: family}: the fresh MalwareBazaar export first, then everything in the app's database."""
    import build_db  # av-db/build_db.py (already parses the MalwareBazaar export)
    out = {}
    try:
        text = build_db.http_get("https://mb-api.abuse.ch/v2/files/exports/%s/recent.csv" % key)
        out.update(build_db.parse_bazaar(text))
    except Exception as e:
        print("export list failed:", str(e)[:100])
    try:
        for h, f in db_hashes().items():
            out.setdefault(h, f)
    except Exception as e:
        print("database list failed:", str(e)[:100])
    print("malware candidates:", len(out))
    return out


class NotFound(Exception):
    """The hash is not in MalwareBazaar (the app database also holds hashes from other sources)."""


def mb_download(key, sha):
    tmpl = os.environ.get("MB_DOWNLOAD_URL")  # optional override, "{sha}" is replaced
    if tmpl:
        raw = http(tmpl.replace("{sha}", sha), headers={"Auth-Key": key})
    else:
        body = urllib.parse.urlencode({"query": "get_file", "sha256_hash": sha}).encode()
        raw = http("https://mb-api.abuse.ch/api/v1/", data=body, headers={"Auth-Key": key})
    if raw[:1] == b"{":
        try:
            status = json.loads(raw.decode("utf-8", "replace")).get("query_status", "")
        except ValueError:
            status = ""
        if status in ("file_not_found", "hash_not_found", "no_results"):
            raise NotFound(status)
        raise IOError("api said: " + " ".join(raw[:160].decode("utf-8", "replace").split()))
    try:
        import pyzipper  # MalwareBazaar archives are AES-encrypted, password "infected"
        z = pyzipper.AESZipFile(io.BytesIO(raw))
        z.setpassword(b"infected")
    except ImportError:
        import zipfile
        z = zipfile.ZipFile(io.BytesIO(raw))
        z.setpassword(b"infected")
    names = z.namelist()
    if not names:
        raise IOError("empty archive")
    data = z.read(names[0])
    if hashlib.sha256(data).hexdigest() != sha:
        raise IOError("sha256 of sample differs")
    return data


def collect_malware(store, seen, want, key):
    if not key:
        print("malware: ABUSECH_AUTH_KEY not set, skipped")
        return 0
    nf_path = os.path.join(os.path.dirname(store) or ".", "notfound.txt")
    notfound = set(open(nf_path).read().split()) if os.path.exists(nf_path) else set()
    cands = [(h, f) for h, f in mb_hashes(key).items() if h not in seen and h not in notfound]
    print("candidates after removing known not-found hashes:", len(cands))
    fresh = cands[:60]            # the export comes first: keep a few of the newest, shuffle the rest
    rest = cands[60:]
    random.Random(int(time.time())).shuffle(rest)
    ok = errors = missing = 0
    new_nf = []
    try:
        for sha, fam in fresh + rest:
            if ok >= want or errors > 60:   # only REAL errors (rate limit, network) stop the run
                break
            try:
                data = mb_download(key, sha)
            except NotFound:
                missing += 1
                new_nf.append(sha)
                time.sleep(0.15)
                continue
            except Exception as e:
                errors += 1
                print("malware download error", sha[:12], str(e)[:120], "(errors so far: %d)" % errors)
                time.sleep(2)
                continue
            if len(data) > MAX_APK:
                continue
            with tempfile.NamedTemporaryFile(suffix=".apk") as t:
                t.write(data)
                t.flush()
                if add(store, sha, 1, "malwarebazaar", t.name, fam):
                    ok += 1
            time.sleep(0.4)
    finally:
        if new_nf:
            with open(nf_path, "a") as f:
                f.write("\n".join(new_nf) + "\n")
    print("malware added:", ok, "| not in MalwareBazaar:", missing, "| real errors:", errors)
    return ok


def merge_contrib(store, directory):
    """Adds benign feature rows exported from phones (ml/contrib/*.jsonl) to the store. Only label 0 and the current vocabulary are accepted."""
    import glob
    import re
    seen = load_seen(store)
    n = len(vocab.NUM_FEATURES)
    added = skipped = 0
    with open(store, "a", encoding="utf-8") as out:
        for path in sorted(glob.glob(os.path.join(directory, "*.jsonl"))):
            for line in open(path, encoding="utf-8"):
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                    ok = (r.get("y") == 0 and r.get("vh") == vocab.VOCAB_HASH and re.fullmatch(r"[0-9a-f]{64}", r.get("s", "")) and
                          re.fullmatch(r"[0-9a-f]*", r.get("d", "x")) and re.fullmatch(r"[0-9a-f]*", r.get("m", "x")) and
                          len(r.get("n", [])) == n and all(isinstance(x, (int, float)) for x in r["n"]))
                except (ValueError, AttributeError, TypeError):
                    ok = False
                if not ok or r["s"] in seen:
                    skipped += 1
                    continue
                seen.add(r["s"])
                out.write(json.dumps({"s": r["s"], "y": 0, "src": "device", "f": "", "vh": r["vh"], "d": r["d"], "m": r["m"], "n": r["n"]}) + "\n")
                added += 1
    print("contributed benign rows added:", added, "skipped:", skipped)
    return added


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", required=True)
    ap.add_argument("--benign", type=int, default=400)
    ap.add_argument("--malware", type=int, default=400)
    ap.add_argument("--contrib", default="")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.store) or ".", exist_ok=True)
    if a.contrib:
        open(a.store, "a").close()
        merge_contrib(a.store, a.contrib)
    if a.benign == 0 and a.malware == 0:
        return
    seen = load_seen(a.store)
    print("store has", len(seen), "samples for vocab", vocab.VOCAB_HASH)
    try:
        collect_benign(a.store, seen, a.benign, int(time.time()) // 86400)
    except Exception as e:
        print("benign collection failed:", str(e)[:200])
    try:
        collect_malware(a.store, seen, a.malware, os.environ.get("ABUSECH_AUTH_KEY", "").strip())
    except Exception as e:
        print("malware collection failed:", str(e)[:200])


if __name__ == "__main__":
    main()
