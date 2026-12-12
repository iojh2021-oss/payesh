"""
PMLM model file (little endian, no pickle, nothing executable). The phone parses it with plain ByteBuffer reads.

  "PMLM"  u32 version=1  u32 model_version (UTC seconds; the phone refuses older ones)
  str vocab_hash (u16 len + utf8)
  f32 threshold
  u32 n_dex  u32 n_man  u32 n_num  u32 h1  u32 h2
  n_dex x str, n_man x str                        (vocabulary, in input order)
  n_num x f32 mean, n_num x f32 std
  W1[in][h1] b1[h1] W2[h1][h2] b2[h2] W3[h2] b3   (f32, row-major; in = n_dex + n_man + n_num)
  str info (u32 len + utf8 JSON, for display only)
Forward: x = [dex bits, man bits, (num-mean)/std]; h1 = relu(x W1 + b1); h2 = relu(h1 W2 + b2); p = sigmoid(h2 . W3 + b3)
"""
import struct

import numpy as np

MAGIC = b"PMLM"


def _s(x: str) -> bytes:
    b = x.encode("utf-8")
    return struct.pack("<H", len(b)) + b


def dump(m: dict) -> bytes:
    o = bytearray()
    o += MAGIC + struct.pack("<II", 1, m["model_version"])
    o += _s(m["vocab_hash"])
    o += struct.pack("<f", m["threshold"])
    nd, nm, nn = len(m["dex"]), len(m["man"]), len(m["mean"])
    h1, h2 = m["W2"].shape
    o += struct.pack("<5I", nd, nm, nn, h1, h2)
    for t in m["dex"] + m["man"]:
        o += _s(t)
    o += np.asarray(m["mean"], "<f4").tobytes() + np.asarray(m["std"], "<f4").tobytes()
    for k in ("W1", "b1", "W2", "b2", "W3", "b3"):
        a = np.asarray(m[k], "<f4")
        o += a.reshape(-1).tobytes()
    info = m["info"].encode("utf-8")
    o += struct.pack("<I", len(info)) + info
    return bytes(o)


def load(b: bytes) -> dict:
    p = 0

    def rd(fmt):
        nonlocal p
        v = struct.unpack_from(fmt, b, p)
        p += struct.calcsize(fmt)
        return v

    def rs():
        nonlocal p
        (n,) = rd("<H")
        s = b[p:p + n].decode("utf-8")
        p += n
        return s

    assert b[:4] == MAGIC
    p = 4
    ver, mv = rd("<II")
    assert ver == 1
    vh = rs()
    (thr,) = rd("<f")
    nd, nm, nn, h1, h2 = rd("<5I")
    toks = [rs() for _ in range(nd + nm)]

    def arr(n):
        nonlocal p
        a = np.frombuffer(b, "<f4", n, p).astype(np.float32)
        p += 4 * n
        return a

    mean, std = arr(nn), arr(nn)
    din = nd + nm + nn
    W1 = arr(din * h1).reshape(din, h1)
    b1 = arr(h1)
    W2 = arr(h1 * h2).reshape(h1, h2)
    b2 = arr(h2)
    W3 = arr(h2)
    b3 = arr(1)
    (il,) = rd("<I")
    info = b[p:p + il].decode("utf-8")
    p += il
    assert p == len(b), "trailing bytes"
    return dict(model_version=mv, vocab_hash=vh, threshold=thr, dex=toks[:nd], man=toks[nd:], mean=mean, std=std,
                W1=W1, b1=b1, W2=W2, b2=b2, W3=W3, b3=b3, info=info)


def predict(m: dict, dex_bits, man_bits, num) -> float:
    x = np.concatenate([np.asarray(dex_bits, np.float32), np.asarray(man_bits, np.float32),
                        (np.asarray(num, np.float32) - m["mean"]) / (m["std"] + np.float32(1e-6))])
    h1 = np.maximum(x @ m["W1"] + m["b1"], 0)
    h2 = np.maximum(h1 @ m["W2"] + m["b2"], 0)
    z = float(h2 @ m["W3"] + m["b3"][0])
    return 1.0 / (1.0 + np.exp(-z))
