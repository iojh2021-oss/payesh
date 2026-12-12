//! Analysis core: streaming SHA-256, case-insensitive multi-pattern matcher, byte entropy.
//! Reads untrusted data, so it is 100% safe Rust with no manual indexing on file contents.
use aho_corasick::AhoCorasick;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;

pub fn hex(b: &[u8]) -> String {
    const HX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(HX[(x >> 4) as usize] as char);
        s.push(HX[(x & 15) as usize] as char);
    }
    s
}

pub fn sha256_file(path: &str) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(hex(&h.finalize()))
}

/// Streaming scanner: feed chunks in order; matches that span chunk borders are still found.
pub struct Scanner {
    ac: Option<AhoCorasick>,
    ids: Vec<i32>,      // automaton pattern index -> index in the caller's array
    found: Vec<bool>,
    matches: Vec<i32>,
    carry: Vec<u8>,
    keep: usize,
    work: Vec<u8>,
    hist: [u64; 256],
    total: u64,
}

impl Scanner {
    pub fn new(pats: &[String]) -> Scanner {
        let mut lp: Vec<Vec<u8>> = Vec::new();
        let mut ids: Vec<i32> = Vec::new();
        for (i, p) in pats.iter().enumerate() {
            let b = p.as_bytes();
            if b.is_empty() || b.len() > 255 {
                continue;
            }
            lp.push(b.to_vec());
            ids.push(i as i32);
        }
        let keep = lp.iter().map(|p| p.len()).max().unwrap_or(1).saturating_sub(1);
        let ac = if lp.is_empty() {
            None
        } else {
            AhoCorasick::builder().ascii_case_insensitive(true).build(&lp).ok()
        };
        let found = vec![false; ids.len()];
        Scanner {
            ac,
            ids,
            found,
            matches: Vec::new(),
            carry: Vec::new(),
            keep,
            work: Vec::new(),
            hist: [0; 256],
            total: 0,
        }
    }

    pub fn feed(&mut self, d: &[u8]) {
        for &b in d {
            self.hist[b as usize] += 1;
        }
        self.total += d.len() as u64;
        if let Some(ac) = &self.ac {
            self.work.clear();
            self.work.extend_from_slice(&self.carry);
            self.work.extend_from_slice(d);
            for m in ac.find_overlapping_iter(&self.work[..]) {
                let pid = m.pattern().as_usize();
                if pid < self.found.len() && !self.found[pid] {
                    self.found[pid] = true;
                    self.matches.push(self.ids[pid]);
                }
            }
            let start = self.work.len().saturating_sub(self.keep);
            self.carry.clear();
            self.carry.extend_from_slice(&self.work[start..]);
        }
    }

    pub fn matches(&self) -> &[i32] {
        &self.matches
    }

    pub fn bytes(&self) -> u64 {
        self.total
    }

    pub fn entropy(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let mut e = 0.0;
        for &c in self.hist.iter() {
            if c == 0 {
                continue;
            }
            let p = c as f64 / self.total as f64;
            e -= p * p.log2();
        }
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_abc() {
        let p = std::env::temp_dir().join("payeshav_sha_test.bin");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(p.to_str().unwrap()).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn scanner_finds_across_chunks_case_insensitive() {
        let mut s = Scanner::new(&["".to_string(), "Evil.Example".to_string(), "zzz".to_string()]);
        s.feed(b"aaaa EVIL.EXA");
        s.feed(b"MPLE bbbb");
        assert_eq!(s.matches(), &[1]);
        assert_eq!(s.bytes(), 22);
    }

    #[test]
    fn entropy_bounds() {
        let mut s = Scanner::new(&[]);
        s.feed(&[7u8; 1000]);
        assert!(s.entropy() < 0.01);
        let mut s2 = Scanner::new(&[]);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        s2.feed(&all);
        assert!(s2.entropy() > 7.99);
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;

    fn next(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    #[test]
    fn empty_and_oversized_patterns_are_ignored() {
        let long = "a".repeat(300);
        let pats = vec![String::new(), long, "abc".to_string()];
        let mut sc = Scanner::new(&pats);
        sc.feed(b"xxABCxx");
        assert_eq!(sc.matches(), &[2]);
    }

    #[test]
    fn entropy_of_uniform_and_constant_data() {
        let mut sc = Scanner::new(&[]);
        let uni: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
        sc.feed(&uni);
        assert!((sc.entropy() - 8.0).abs() < 1e-9);
        let mut z = Scanner::new(&[]);
        z.feed(&[0u8; 4096]);
        assert!(z.entropy().abs() < 1e-12);
    }

    /// Ignored by default (runs in the non-blocking "robustness" CI step): a pattern cut at every possible offset is still found.
    #[test]
    #[ignore]
    fn pattern_split_at_every_offset() {
        let data = b"....malware-c2.example....";
        for cut in 0..=data.len() {
            let mut sc = Scanner::new(&["malware-c2.example".to_string()]);
            sc.feed(&data[..cut]);
            sc.feed(&data[cut..]);
            assert_eq!(sc.matches(), &[0], "cut at {}", cut);
        }
    }

    /// Ignored by default: random patterns and chunks must never panic and the counters must stay consistent.
    #[test]
    #[ignore]
    fn scanner_random_robustness() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..300 {
            let np = (next(&mut s) % 20) as usize;
            let pats: Vec<String> = (0..np)
                .map(|_| {
                    let l = (next(&mut s) % 40) as usize;
                    (0..l).map(|_| (b'a' + (next(&mut s) % 26) as u8) as char).collect()
                })
                .collect();
            let mut sc = Scanner::new(&pats);
            let mut total = 0u64;
            for _ in 0..(next(&mut s) % 30) {
                let n = (next(&mut s) % 5000) as usize;
                let buf: Vec<u8> = (0..n).map(|_| next(&mut s) as u8).collect();
                total += n as u64;
                sc.feed(&buf);
            }
            assert_eq!(sc.bytes(), total);
            let e = sc.entropy();
            assert!(e >= 0.0 && e <= 8.0 + 1e-9);
            for &m in sc.matches() {
                assert!((m as usize) < pats.len());
            }
        }
    }
}
