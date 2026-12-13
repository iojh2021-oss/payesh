"""
APK -> feature vector. MUST stay identical to the Kotlin implementation (MlFeatures.kt):
  * DEX bits     : token occurs, case-insensitive ASCII, in the bytes of any top-level classes*.dex
  * manifest bits: token occurs (UTF-8 or UTF-16LE) in AndroidManifest.xml
  * numeric      : see vocab.NUM_FEATURES (all derived from the ZIP central directory and the file size)
Nothing is executed; the APK is only read as bytes.
"""
import math
import os
import re
import zipfile

import vocab

try:  # fast path (CI installs it); the plain substring path gives identical results
    import ahocorasick
except Exception:  # pragma: no cover
    ahocorasick = None

DEX_RE = re.compile(r"^classes\d*\.dex$")
MAX_ENTRY = 80_000_000   # same limit as the phone side

_dex_pat = [t.lower().encode("utf-8") for t in vocab.DEX_TOKENS]
_man_utf8 = [t.lower().encode("utf-8") for t in vocab.MANIFEST_TOKENS]
_man_utf16 = [t.lower().encode("utf-16-le") for t in vocab.MANIFEST_TOKENS]

_auto = None
_auto_failed = False
FORCE_PLAIN = False  # tests compare the fast path with the plain substring path


def _automaton():
    """Aho-Corasick over latin-1 text: each byte maps to exactly one character, so matching is byte-exact."""
    global _auto, _auto_failed
    if _auto is None and ahocorasick is not None and not _auto_failed:
        try:
            a = ahocorasick.Automaton()
            for i, p in enumerate(_dex_pat):
                a.add_word(p.decode("latin-1"), i)
            a.make_automaton()
            _auto = a
        except Exception:  # any library quirk: fall back to the plain path instead of breaking the run
            _auto_failed = True
    return _auto


def dex_hits(data: bytes, hits: set) -> None:
    low = data.lower()  # ASCII-only lowering for bytes, same as the native scanner
    a = None if FORCE_PLAIN else _automaton()
    if a is not None:
        try:
            for _end, i in a.iter(low.decode("latin-1")):
                hits.add(i)
            return
        except Exception:
            pass
    for i, p in enumerate(_dex_pat):
        if i not in hits and p in low:
            hits.add(i)


def manifest_hits(data: bytes) -> set:
    low = data.lower()
    return {i for i in range(len(_man_utf8)) if _man_utf8[i] in low or _man_utf16[i] in low}


def numeric(apk_bytes: int, names_sizes: list) -> list:
    n_dex = 0
    dex_bytes = 0
    so = 0
    embedded = 0
    v1 = 0
    for name, size in names_sizes:
        low = name.lower()
        if DEX_RE.match(name):
            n_dex += 1
            dex_bytes += max(size, 0)
        elif low.endswith((".dex", ".jar", ".apk")):
            embedded = 1
        if name.startswith("lib/") and low.endswith(".so"):
            so += 1
        if name.startswith("META-INF/") and low.endswith((".rsa", ".dsa", ".ec")):
            v1 = 1
    return [
        math.log1p(apk_bytes) / 20.0,
        math.log1p(len(names_sizes)) / 10.0,
        min(n_dex, 8) / 8.0,
        1.0 if so > 0 else 0.0,
        math.log1p(so) / 6.0,
        float(embedded),
        float(v1),
        math.log1p(dex_bytes) / 20.0,
    ]


def extract(path: str):
    """Returns (dex_bits: list[int], man_bits: list[int], num: list[float]) or None when the file is not a readable APK."""
    try:
        size = os.path.getsize(path)
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            names_sizes = [(i.filename, i.file_size) for i in infos]
            dh = set()
            mh = set()
            has_manifest = False
            for i in infos:
                if i.file_size > MAX_ENTRY:
                    continue
                if i.filename == "AndroidManifest.xml":
                    has_manifest = True
                    mh = manifest_hits(z.read(i))
                elif DEX_RE.match(i.filename):
                    dex_hits(z.read(i), dh)
            if not has_manifest:
                return None
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        return None
    dex = [1 if i in dh else 0 for i in range(len(vocab.DEX_TOKENS))]
    man = [1 if i in mh else 0 for i in range(len(vocab.MANIFEST_TOKENS))]
    return dex, man, numeric(size, names_sizes)


def pack_bits(bits: list) -> str:
    n = 0
    for i, b in enumerate(bits):
        if b:
            n |= 1 << i
    return format(n, "x")


def unpack_bits(h: str, length: int) -> list:
    n = int(h, 16) if h else 0
    return [(n >> i) & 1 for i in range(length)]
