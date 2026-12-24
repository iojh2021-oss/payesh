#!/usr/bin/env python3
"""
Self-test of the ML pipeline on SYNTHETIC apks (no network, no real malware): features -> train -> export -> reload -> same predictions.
  python3 ml/test_ml.py                      run the tests
  python3 ml/test_ml.py --golden DIR         also write golden files for the Kotlin unit tests (tiny model + tiny apk)
"""
import io
import json
import os
import random
import sys
import tempfile
import unittest
import zipfile

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features  # noqa: E402
import pmlm  # noqa: E402
import train  # noqa: E402
import vocab  # noqa: E402

BAD_DEX = list(range(0, 40))       # "suspicious" token indices used by the synthetic malware family
BAD_MAN = list(range(0, 10))


def make_apk(path, rng, malware):
    dex_idx = set(i for i in range(len(vocab.DEX_TOKENS)) if rng.random() < 0.05)
    man_idx = set(i for i in range(len(vocab.MANIFEST_TOKENS)) if rng.random() < 0.06)
    if malware:
        dex_idx |= set(i for i in BAD_DEX if rng.random() < 0.5)
        man_idx |= set(i for i in BAD_MAN if rng.random() < 0.6)
    pieces = [os.urandom(rng.randint(20, 400)) for _ in range(30)]
    for i in dex_idx:
        t = vocab.DEX_TOKENS[i]
        t = "".join(c.upper() if rng.random() < 0.3 else c for c in t)  # case must not matter
        pieces.append(t.encode("utf-8"))
    rng.shuffle(pieces)
    dex = b"".join(pieces)  # tokens are never cut in half
    man = bytearray(os.urandom(300))
    for i in man_idx:
        t = vocab.MANIFEST_TOKENS[i]
        man += t.encode("utf-16-le") if rng.random() < 0.7 else t.encode("utf-8")
        man += b"\x00\x01"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", bytes(man))
        z.writestr("classes.dex", bytes(dex))
        z.writestr("META-INF/CERT.RSA", b"x" * 50)
        if malware and rng.random() < 0.5:
            z.writestr("assets/payload.dex", os.urandom(500))
        if rng.random() < 0.3:
            z.writestr("lib/arm64-v8a/libx.so", os.urandom(300))
    return dex_idx, man_idx


class T(unittest.TestCase):
    def test_fast_path_equals_plain_path(self):
        """Needs pyahocorasick (installed in CI); skipped where it is missing."""
        if features.ahocorasick is None:
            self.skipTest("pyahocorasick not installed")
        rng = random.Random(9)
        for _ in range(40):
            pieces = [os.urandom(rng.randint(10, 300)) for _ in range(20)]
            pieces += [vocab.DEX_TOKENS[rng.randrange(len(vocab.DEX_TOKENS))].upper().encode() for _ in range(rng.randint(0, 25))]
            rng.shuffle(pieces)
            data = b"".join(pieces)
            fast, plain = set(), set()
            features.FORCE_PLAIN = False
            features.dex_hits(data, fast)
            features.FORCE_PLAIN = True
            try:
                features.dex_hits(data, plain)
            finally:
                features.FORCE_PLAIN = False
            self.assertEqual(fast, plain)
        self.assertFalse(features._auto_failed, "the automaton could not be built; the plain path was used instead")

    def test_collect_malware_skips_unknown_hashes_and_remembers_them(self):
        import collect
        from unittest import mock
        rng = random.Random(3)
        with tempfile.TemporaryDirectory() as d:
            apks = {}
            for i in range(30):
                p = os.path.join(d, "s%d.apk" % i)
                make_apk(p, rng, True)
                data = open(p, "rb").read()
                apks["%064x" % (i + 1)] = data
            known = list(apks)[:10]                                   # only 10 of 30 exist "in MalwareBazaar"
            allh = {h: "fam%d" % (i % 3) for i, h in enumerate(apks)}

            def fake(key, sha):
                if sha not in known:
                    raise collect.NotFound("file_not_found")
                return apks[sha]

            store = os.path.join(d, "f.jsonl")
            with mock.patch.object(collect, "mb_hashes", lambda k: allh), mock.patch.object(collect, "mb_download", fake), \
                    mock.patch("time.sleep"):
                n = collect.collect_malware(store, set(), 50, "key")
                self.assertEqual(n, 10)
                nf = open(os.path.join(d, "notfound.txt")).read().split()
                self.assertEqual(len(nf), 20)
                # second run: nothing new, the 20 unknown hashes are not asked again
                asked = []
                def fake2(key, sha):
                    asked.append(sha)
                    return fake(key, sha)
                with mock.patch.object(collect, "mb_download", fake2):
                    n2 = collect.collect_malware(store, collect.load_seen(store), 50, "key")
                self.assertEqual(n2, 0)
                self.assertEqual(asked, [])
            rows = [json.loads(l) for l in open(store)]
            self.assertTrue(all(r["y"] == 1 and r["f"].startswith("fam") for r in rows))

    def test_merge_contrib_accepts_only_valid_benign_rows(self):
        import collect
        with tempfile.TemporaryDirectory() as d:
            c = os.path.join(d, "contrib"); os.makedirs(c)
            n = len(vocab.NUM_FEATURES)
            def row(s, y=0, vh=None, num=None):
                return json.dumps({"s": s, "y": y, "src": "device", "f": "", "vh": vh or vocab.VOCAB_HASH, "d": "1f", "m": "0", "n": num if num is not None else [0.1] * n})
            good1, good2 = "a" * 64, "b" * 64
            lines = [row(good1), row(good1), row(good2), row("c" * 64, y=1), row("d" * 64, vh="deadbeefdeadbeef"),
                     row("e" * 64, num=[0.1]), row("xyz"), "not json"]
            open(os.path.join(c, "p.jsonl"), "w").write("\n".join(lines) + "\n")
            store = os.path.join(d, "f.jsonl"); open(store, "w").close()
            self.assertEqual(collect.merge_contrib(store, c), 2)
            self.assertEqual(collect.merge_contrib(store, c), 0)      # idempotent
            rows = [json.loads(l) for l in open(store)]
            self.assertEqual({r["s"] for r in rows}, {good1, good2})
            self.assertTrue(all(r["y"] == 0 for r in rows))

    def test_bit_packing(self):
        for n in (0, 1, 7, 8, 63, 300):
            bits = [random.randint(0, 1) for _ in range(n)]
            self.assertEqual(features.unpack_bits(features.pack_bits(bits), n), bits)

    def test_extract_matches_what_was_planted(self):
        rng = random.Random(1)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.apk")
            dex_idx, man_idx = make_apk(p, rng, True)
            dex, man, num = features.extract(p)
            # every planted token is found; extra hits can only come from random bytes matching a token (practically never)
            self.assertTrue(dex_idx <= {i for i, b in enumerate(dex) if b})
            self.assertTrue(man_idx <= {i for i, b in enumerate(man) if b})
            self.assertEqual(len(num), len(vocab.NUM_FEATURES))
            self.assertIsNone(features.extract(os.path.join(d, "missing.apk")))
            open(os.path.join(d, "bad.apk"), "wb").write(b"not a zip")
            self.assertIsNone(features.extract(os.path.join(d, "bad.apk")))

    def test_train_export_reload(self):
        rng = random.Random(5)
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "f.jsonl")
            with open(store, "w") as f:
                for i in range(1200):
                    mal = i % 3 == 0
                    p = os.path.join(d, "x.apk")
                    make_apk(p, rng, mal)
                    dex, man, num = features.extract(p)
                    f.write(json.dumps({"s": "%08x%056x" % (rng.getrandbits(32), i), "y": int(mal), "vh": vocab.VOCAB_HASH,
                                        "f": ("fam%d" % (i % 60)) if mal else "",
                                        "d": features.pack_bits(dex), "m": features.pack_bits(man), "n": num}) + "\n")
            out, rep = os.path.join(d, "m.pmlm"), os.path.join(d, "r.json")
            sys.argv = ["train", "--store", store, "--out", out, "--report", rep, "--h1", "64", "--h2", "32", "--epochs", "25",
                        "--min-benign", "300", "--min-malware", "150", "--max-fpr", "0.05"]  # tiny synthetic test set: 1 false positive = 1.5 %
            with self.assertRaises(SystemExit):
                train.main()
            r = json.load(open(rep))
            self.assertTrue(r["published"], r)
            self.assertGreater(r["test_auc"], 0.97)
            self.assertLessEqual(r["test_fpr"], 0.05)
            m = pmlm.load(open(out, "rb").read())
            self.assertEqual(len(m["dex"]), len(vocab.DEX_TOKENS))
            # a malware-looking and a benign-looking vector get sensible, different scores
            nd, nm = len(vocab.DEX_TOKENS), len(vocab.MANIFEST_TOKENS)
            bad = [1 if i in BAD_DEX else 0 for i in range(nd)]
            badm = [1 if i in BAD_MAN else 0 for i in range(nm)]
            num = [0.5, 0.5, 0.125, 0, 0, 0, 1, 0.4]
            self.assertGreater(pmlm.predict(m, bad, badm, num), m["threshold"])
            self.assertLess(pmlm.predict(m, [0] * nd, [0] * nm, num), 0.5)

    def test_golden_files_match_vocab(self):
        g = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "src", "test", "resources", "golden.txt")
        if os.path.exists(g):
            self.assertIn("vocab=" + vocab.VOCAB_HASH, open(g).read(), "vocab.py changed: run  python3 ml/test_ml.py --golden app/src/test/resources")

    def test_gate_blocks_tiny_data(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "f.jsonl")
            open(store, "w").close()
            sys.argv = ["train", "--store", store, "--out", os.path.join(d, "m"), "--report", os.path.join(d, "r.json")]
            with self.assertRaises(SystemExit):
                train.main()
            self.assertFalse(json.load(open(os.path.join(d, "r.json")))["published"])
            self.assertFalse(os.path.exists(os.path.join(d, "m")))


def write_golden(dest):
    os.makedirs(dest, exist_ok=True)
    g = np.random.default_rng(3)
    nd, nm, nn = len(vocab.DEX_TOKENS), len(vocab.MANIFEST_TOKENS), len(vocab.NUM_FEATURES)
    din, h1, h2 = nd + nm + nn, 8, 4
    model = dict(model_version=1700000000, vocab_hash=vocab.VOCAB_HASH, threshold=0.8, dex=vocab.DEX_TOKENS, man=vocab.MANIFEST_TOKENS,
                 mean=g.random(nn).astype(np.float32), std=(g.random(nn) + 0.5).astype(np.float32),
                 W1=(g.standard_normal((din, h1)) * 0.3).astype(np.float32), b1=g.standard_normal(h1).astype(np.float32) * 0.1,
                 W2=(g.standard_normal((h1, h2)) * 0.5).astype(np.float32), b2=g.standard_normal(h2).astype(np.float32) * 0.1,
                 W3=g.standard_normal(h2).astype(np.float32), b3=np.array([0.1], np.float32), info='{"golden":true}')
    open(os.path.join(dest, "golden.pmlm"), "wb").write(pmlm.dump(model))
    cases = []
    for _ in range(6):
        db = [int(x) for x in (g.random(nd) < 0.1)]
        mb = [int(x) for x in (g.random(nm) < 0.1)]
        num = [float(x) for x in g.random(nn)]
        cases.append({"dex": [i for i, b in enumerate(db) if b], "man": [i for i, b in enumerate(mb) if b], "num": num,
                      "p": pmlm.predict(model, db, mb, num)})
    # a small APK whose features Python computed; Kotlin must reproduce them exactly
    rng = random.Random(11)
    apk = os.path.join(dest, "golden-apk.zip")
    make_apk(apk, rng, True)
    dex, man, num = features.extract(apk)
    lines = []
    for c in cases:
        lines.append("case p=%r dex=%s man=%s num=%s" % (float(c["p"]), ",".join(map(str, c["dex"])), ",".join(map(str, c["man"])),
                                                         ",".join(repr(x) for x in c["num"])))
    lines.append("apk dex=%s man=%s num=%s" % (",".join(str(i) for i, b in enumerate(dex) if b),
                                              ",".join(str(i) for i, b in enumerate(man) if b), ",".join(repr(x) for x in num)))
    lines.append("vocab=" + vocab.VOCAB_HASH)
    open(os.path.join(dest, "golden.txt"), "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    if "--golden" in sys.argv:
        i = sys.argv.index("--golden")
        write_golden(sys.argv[i + 1])
        del sys.argv[i:i + 2]
    unittest.main()
