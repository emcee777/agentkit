//! Pure-Rust BM25 full-text search index & text similarity helpers.
//!
//! Zero external search engine / C FFI dependencies. Strictly O(1) incremental
//! document length accounting, ranked retrieval, snippet extraction, and Jaccard similarity.

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct IndexedDoc {
    pub id: String,
    pub text: String,
    pub len: usize,
    pub term_freqs: HashMap<String, usize>,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub doc_index: usize,
    pub id: String,
    pub score: f64,
    pub snippet: String,
}

#[derive(Debug, Default, Clone)]
pub struct Bm25Index {
    docs: Vec<IndexedDoc>,
    postings: HashMap<String, Vec<(usize, usize)>>,
    total_len: usize,
    avg_doc_len: f64,
}

impl Bm25Index {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_document(&mut self, id: impl Into<String>, text: impl Into<String>) {
        let id = id.into();
        let text = text.into();
        let tokens = tokenize(&text);
        let len = tokens.len();
        let mut tf: HashMap<String, usize> = HashMap::new();
        for tok in tokens {
            *tf.entry(tok).or_insert(0) += 1;
        }
        let doc_idx = self.docs.len();
        for (term, &freq) in &tf {
            self.postings
                .entry(term.clone())
                .or_default()
                .push((doc_idx, freq));
        }
        self.total_len += len;
        self.docs.push(IndexedDoc {
            id,
            text,
            len,
            term_freqs: tf,
        });
        self.avg_doc_len = (self.total_len as f64 / self.docs.len() as f64).max(1.0);
    }

    pub fn len(&self) -> usize {
        self.docs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    /// Okapi BM25 ranking (k1 = 1.5, b = 0.75).
    pub fn search(&self, query: &str, top_k: usize) -> Vec<SearchHit> {
        if self.docs.is_empty() || top_k == 0 {
            return Vec::new();
        }
        let q_terms: Vec<String> = tokenize(query);
        if q_terms.is_empty() {
            return Vec::new();
        }
        let unique_q: HashSet<&str> = q_terms.iter().map(|s| s.as_str()).collect();

        let n = self.docs.len() as f64;
        let k1 = 1.5_f64;
        let b = 0.75_f64;
        let mut scores: HashMap<usize, f64> = HashMap::new();

        for term in &unique_q {
            if let Some(plist) = self.postings.get(*term) {
                let df = plist.len() as f64;
                let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                for &(doc_idx, tf) in plist {
                    let dl = self.docs[doc_idx].len as f64;
                    let tf_f = tf as f64;
                    let denom = tf_f + k1 * (1.0 - b + b * (dl / self.avg_doc_len));
                    let score = idf * (tf_f * (k1 + 1.0)) / denom.max(1e-9);
                    *scores.entry(doc_idx).or_insert(0.0) += score;
                }
            }
        }

        let mut ranked: Vec<(usize, f64)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        ranked.truncate(top_k);

        ranked
            .into_iter()
            .map(|(doc_idx, score)| {
                let doc = &self.docs[doc_idx];
                SearchHit {
                    doc_index: doc_idx,
                    id: doc.id.clone(),
                    score,
                    snippet: extract_snippet(&doc.text, &q_terms, 180),
                }
            })
            .collect()
    }
}

/// Tokenize text into lowercase search terms.
/// Keeps tokens of length >= 2 as well as single ASCII digits (`0`-`9`) so exit codes
/// and numeric values remain distinguishable in search & deduplication.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            if cur.len() >= 2 || (cur.len() == 1 && cur.bytes().all(|b| b.is_ascii_digit())) {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 || (cur.len() == 1 && cur.bytes().all(|b| b.is_ascii_digit())) {
        out.push(cur);
    }
    out
}

pub fn jaccard_similarity(a: &str, b: &str) -> f64 {
    let sa: HashSet<String> = tokenize(a).into_iter().collect();
    let sb: HashSet<String> = tokenize(b).into_iter().collect();
    if sa.is_empty() && sb.is_empty() {
        return 1.0;
    }
    let inter = sa.intersection(&sb).count() as f64;
    let union = sa.union(&sb).count() as f64;
    if union == 0.0 { 0.0 } else { inter / union }
}

pub fn extract_snippet(text: &str, query_terms: &[String], max_chars: usize) -> String {
    let lower = text.to_lowercase();
    let hit_byte = query_terms
        .iter()
        .filter_map(|t| lower.find(t.as_str()))
        .min()
        .unwrap_or(0);

    let chars: Vec<char> = text.chars().collect();
    let mut byte_acc = 0usize;
    let mut hit_char = 0usize;
    for (idx, ch) in chars.iter().enumerate() {
        if byte_acc >= hit_byte {
            hit_char = idx;
            break;
        }
        byte_acc += ch.len_utf8();
    }

    let start = hit_char.saturating_sub(max_chars / 3);
    let end = (start + max_chars).min(chars.len());
    let mut snippet: String = chars[start..end].iter().collect();
    snippet = snippet.replace(['\n', '\r', '\t'], " ");
    while snippet.contains("  ") {
        snippet = snippet.replace("  ", " ");
    }
    let prefix = if start > 0 { "..." } else { "" };
    let suffix = if end < chars.len() { "..." } else { "" };
    format!("{prefix}{}{suffix}", snippet.trim())
}
