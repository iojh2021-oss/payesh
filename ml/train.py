#!/usr/bin/env python3
"""
Train the on-device malware classifier (numpy only: reproducible, no pickle, no GPU) and decide whether it may be published.

  python3 ml/train.py --store data/features.jsonl --out model/model.pmlm --report model/report.json

The model is only written when it passes the quality gate (enough data, AUC, detection rate and false-positive rate on a held-out
test split). Otherwise nothing is published and the phones keep the previous model.
"""
import argparse
import hashlib
import json
import os
import sys
import time

import numpy as np

import features
import pmlm
import vocab

TARGET_FPR = 0.005


def load_store(path):
    rows = {}
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("vh") != vocab.VOCAB_HASH or r.get("y") not in (0, 1):
                continue
            rows[r["s"]] = r
    return list(rows.values())


def matrices(rows):
    nd, nm = len(vocab.DEX_TOKENS), len(vocab.MANIFEST_TOKENS)
    X = np.zeros((len(rows), nd + nm), np.float32)
    N = np.zeros((len(rows), len(vocab.NUM_FEATURES)), np.float32)
    y = np.zeros(len(rows), np.float32)
    for i, r in enumerate(rows):
        X[i, :nd] = features.unpack_bits(r["d"], nd)
        X[i, nd:] = features.unpack_bits(r["m"], nm)
        N[i] = r["n"]
        y[i] = r["y"]
    return X, N, y


_NO_FAMILY = {"", "unknown", "n/a", "none", "-", "null"}


def split_of(r) -> int:
    """0 train / 1 validation / 2 test. Malware of one family always lands in the same split, so the test set measures
    detection of families the model has never seen (near-duplicate samples would otherwise inflate every metric)."""
    fam = (r.get("f") or "").strip().lower()
    key = "fam:" + fam if (r.get("y") == 1 and fam not in _NO_FAMILY) else "sha:" + r["s"]
    b = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 100
    return 0 if b < 70 else (1 if b < 85 else 2)


def rankdata(a):
    u, inv, cnt = np.unique(a, return_inverse=True, return_counts=True)
    cs = np.cumsum(cnt)
    return ((cs - cnt + 1 + cs) / 2.0)[inv]


def auc(y, s):
    pos = int((y == 1).sum())
    neg = len(y) - pos
    if pos == 0 or neg == 0:
        return float("nan")
    r = rankdata(s)
    return float((r[y == 1].sum() - pos * (pos + 1) / 2.0) / (pos * neg))


class Mlp:
    def __init__(self, din, h1, h2, seed):
        g = np.random.default_rng(seed)
        self.p = {
            "W1": (g.standard_normal((din, h1)) * np.sqrt(2.0 / din)).astype(np.float32), "b1": np.zeros(h1, np.float32),
            "W2": (g.standard_normal((h1, h2)) * np.sqrt(2.0 / h1)).astype(np.float32), "b2": np.zeros(h2, np.float32),
            "W3": (g.standard_normal((h2, 1)) * np.sqrt(1.0 / h2)).astype(np.float32), "b3": np.zeros(1, np.float32),
        }
        self.m = {k: np.zeros_like(v) for k, v in self.p.items()}
        self.v = {k: np.zeros_like(v) for k, v in self.p.items()}
        self.t = 0

    def forward(self, X, drop=0.0, rng=None):
        P = self.p
        z1 = X @ P["W1"] + P["b1"]
        a1 = np.maximum(z1, 0)
        m1 = m2 = None
        if drop > 0:
            m1 = (rng.random(a1.shape) >= drop).astype(np.float32) / (1 - drop)
            a1 = a1 * m1
        z2 = a1 @ P["W2"] + P["b2"]
        a2 = np.maximum(z2, 0)
        if drop > 0:
            m2 = (rng.random(a2.shape) >= drop).astype(np.float32) / (1 - drop)
            a2 = a2 * m2
        z3 = (a2 @ P["W3"] + P["b3"]).reshape(-1)
        p = 1.0 / (1.0 + np.exp(-np.clip(z3, -30, 30)))
        return p.astype(np.float32), (X, z1, a1, m1, z2, a2, m2)

    def step(self, X, y, w, lr, l2, drop, rng):
        P = self.p
        p, (X, z1, a1, m1, z2, a2, m2) = self.forward(X, drop, rng)
        B = len(y)
        dz3 = ((p - y) * w / B).reshape(-1, 1).astype(np.float32)
        g = {"W3": a2.T @ dz3, "b3": dz3.sum(0)}
        da2 = dz3 @ P["W3"].T
        if m2 is not None:
            da2 = da2 * m2
        dz2 = da2 * (z2 > 0)
        g["W2"], g["b2"] = a1.T @ dz2, dz2.sum(0)
        da1 = dz2 @ P["W2"].T
        if m1 is not None:
            da1 = da1 * m1
        dz1 = da1 * (z1 > 0)
        g["W1"], g["b1"] = X.T @ dz1, dz1.sum(0)
        self.t += 1
        for k in P:
            gk = g[k] + (l2 * P[k] if k.startswith("W") else 0)
            self.m[k] = 0.9 * self.m[k] + 0.1 * gk
            self.v[k] = 0.999 * self.v[k] + 0.001 * gk * gk
            mh = self.m[k] / (1 - 0.9 ** self.t)
            vh = self.v[k] / (1 - 0.999 ** self.t)
            P[k] = (P[k] - lr * mh / (np.sqrt(vh) + 1e-8)).astype(np.float32)

    def predict(self, X):
        return self.forward(X)[0]


def fit(Xtr, ytr, Xva, yva, h1, h2, seed, epochs=60, patience=8, lr=1e-3, l2=1e-4, drop=0.2, batch=128):
    rng = np.random.default_rng(seed)
    net = Mlp(Xtr.shape[1], h1, h2, seed)
    npos = max(1, int((ytr == 1).sum()))
    nneg = max(1, int((ytr == 0).sum()))
    wpos, wneg = len(ytr) / (2.0 * npos), len(ytr) / (2.0 * nneg)
    best, best_p, bad = -1.0, None, 0
    for ep in range(epochs):
        idx = rng.permutation(len(ytr))
        for i in range(0, len(idx), batch):
            b = idx[i:i + batch]
            w = np.where(ytr[b] == 1, wpos, wneg).astype(np.float32)
            net.step(Xtr[b], ytr[b], w, lr, l2, drop, rng)
        a = auc(yva, net.predict(Xva))
        if a > best + 1e-5:
            best, best_p, bad = a, {k: v.copy() for k, v in net.p.items()}, 0
        else:
            bad += 1
            if bad >= patience:
                break
    net.p = best_p
    return net, best


def metrics_at(y, s, thr):
    pos, neg = (y == 1), (y == 0)
    return {
        "tpr": float(((s >= thr) & pos).sum() / max(1, pos.sum())),
        "fpr": float(((s >= thr) & neg).sum() / max(1, neg.sum())),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--h1", type=int, default=512)
    ap.add_argument("--h2", type=int, default=256)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--min-benign", type=int, default=500)
    ap.add_argument("--min-malware", type=int, default=300)
    ap.add_argument("--min-auc", type=float, default=0.97)
    ap.add_argument("--min-tpr", type=float, default=0.80)
    ap.add_argument("--max-fpr", type=float, default=0.01)
    ap.add_argument("--epochs", type=int, default=60)
    a = ap.parse_args()

    rows = load_store(a.store)
    nb = sum(1 for r in rows if r["y"] == 0)
    nm = sum(1 for r in rows if r["y"] == 1)
    fams = {(r.get("f") or "").strip().lower() for r in rows if r["y"] == 1} - _NO_FAMILY
    rep = {"vocab_hash": vocab.VOCAB_HASH, "n_benign": nb, "n_malware": nm, "n_families": len(fams), "published": False, "reason": ""}

    def finish(reason=None):
        if reason:
            rep["reason"] = reason
        os.makedirs(os.path.dirname(a.report) or ".", exist_ok=True)
        with open(a.report, "w", encoding="utf-8") as f:
            json.dump(rep, f, indent=1, ensure_ascii=False)
        print(json.dumps(rep, ensure_ascii=False))
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a") as f:
                f.write("published=%s\n" % ("true" if rep["published"] else "false"))
        sys.exit(0)

    if nb < a.min_benign or nm < a.min_malware:
        finish("not enough data: %d benign / %d malware (need %d / %d)" % (nb, nm, a.min_benign, a.min_malware))

    X, N, y = matrices(rows)
    sp = np.array([split_of(r) for r in rows])
    mean = N[sp == 0].mean(0)
    std = N[sp == 0].std(0)
    Z = np.concatenate([X, (N - mean) / (std + 1e-6)], 1).astype(np.float32)
    tr, va, te = (sp == 0), (sp == 1), (sp == 2)
    if min(int((y[s] == c).sum()) for s in (tr, va, te) for c in (0, 1)) < 20:
        finish("a split has fewer than 20 samples of one class")

    net, vauc = fit(Z[tr], y[tr], Z[va], y[va], a.h1, a.h2, a.seed, a.epochs)
    sva, ste = net.predict(Z[va]), net.predict(Z[te])
    thr = float(max(0.5, np.quantile(sva[y[va] == 0], 1 - TARGET_FPR)))
    tm = metrics_at(y[te], ste, thr)
    rep.update({"val_auc": vauc, "test_auc": auc(y[te], ste), "threshold": thr, "test_tpr": tm["tpr"], "test_fpr": tm["fpr"],
                "n_train": int(tr.sum()), "n_val": int(va.sum()), "n_test": int(te.sum()),
                "trained_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    if not (rep["test_auc"] >= a.min_auc and tm["tpr"] >= a.min_tpr and tm["fpr"] <= a.max_fpr):
        finish("quality gate failed (need AUC>=%.3f, TPR>=%.2f, FPR<=%.3f)" % (a.min_auc, a.min_tpr, a.max_fpr))

    model = dict(
        model_version=int(time.time()), vocab_hash=vocab.VOCAB_HASH, threshold=thr,
        dex=vocab.DEX_TOKENS, man=vocab.MANIFEST_TOKENS, mean=mean, std=std,
        W1=net.p["W1"], b1=net.p["b1"], W2=net.p["W2"], b2=net.p["b2"], W3=net.p["W3"].reshape(-1), b3=net.p["b3"],
        info=json.dumps({k: rep[k] for k in ("n_benign", "n_malware", "n_train", "test_auc", "test_tpr", "test_fpr", "trained_utc")}),
    )
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "wb") as f:
        f.write(pmlm.dump(model))
    rep["published"] = True
    finish("ok")


if __name__ == "__main__":
    main()
