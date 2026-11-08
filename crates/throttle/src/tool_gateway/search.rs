//! Deterministic local BM25 search over an already-authorized tool view.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct SearchDocument {
    pub canonical: String,
    pub wire_name: String,
    pub description: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchHit {
    pub canonical: String,
    pub wire_name: String,
    pub summary: String,
    pub score: f64,
}

pub fn search(query: &str, documents: &[SearchDocument], limit: usize) -> Vec<SearchHit> {
    if documents.is_empty() || limit == 0 {
        return Vec::new();
    }
    let query_terms = tokenize(query).into_iter().collect::<BTreeSet<_>>();
    if query_terms.is_empty() {
        return Vec::new();
    }
    let tokenized = documents
        .iter()
        .map(|document| {
            let text = format!(
                "{} {} {}",
                document.canonical, document.wire_name, document.description
            );
            let terms = tokenize(&text);
            let mut frequencies = BTreeMap::<String, usize>::new();
            for term in &terms {
                *frequencies.entry(term.clone()).or_default() += 1;
            }
            (terms.len(), frequencies)
        })
        .collect::<Vec<_>>();
    let average_length = tokenized
        .iter()
        .map(|(length, _)| *length as f64)
        .sum::<f64>()
        / tokenized.len() as f64;
    let mut document_frequency = BTreeMap::<String, usize>::new();
    for term in &query_terms {
        document_frequency.insert(
            term.clone(),
            tokenized
                .iter()
                .filter(|(_, frequencies)| frequencies.contains_key(term))
                .count(),
        );
    }
    let count = documents.len() as f64;
    let mut hits = documents
        .iter()
        .zip(&tokenized)
        .filter_map(|(document, (length, frequencies))| {
            let score = query_terms.iter().fold(0.0, |score, term| {
                let frequency = frequencies.get(term).copied().unwrap_or(0) as f64;
                if frequency == 0.0 {
                    return score;
                }
                let containing = document_frequency.get(term).copied().unwrap_or(0) as f64;
                let inverse = ((count - containing + 0.5) / (containing + 0.5) + 1.0).ln();
                let normalized = frequency * 2.2
                    / (frequency
                        + 1.2 * (0.25 + 0.75 * (*length as f64 / average_length.max(1.0))));
                score + inverse * normalized
            });
            (score > 0.0).then(|| SearchHit {
                canonical: document.canonical.clone(),
                wire_name: document.wire_name.clone(),
                summary: one_line(&document.description),
                score,
            })
        })
        .collect::<Vec<_>>();
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.canonical.cmp(&b.canonical))
    });
    hits.truncate(limit.min(100));
    hits
}

fn tokenize(value: &str) -> Vec<String> {
    value
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|term| !term.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn one_line(value: &str) -> String {
    let line = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.len() <= 240 {
        return line;
    }
    let mut boundary = 240;
    while !line.is_char_boundary(boundary) {
        boundary -= 1;
    }
    format!("{}…", &line[..boundary])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_is_deterministic_and_limited_to_the_supplied_view() {
        let visible = vec![
            SearchDocument {
                canonical: "linear/create_issue".to_owned(),
                wire_name: "linear__create_issue".to_owned(),
                description: "Create a Linear issue".to_owned(),
            },
            SearchDocument {
                canonical: "git/read_file".to_owned(),
                wire_name: "git__read_file".to_owned(),
                description: "Read repository content".to_owned(),
            },
        ];
        let first = search("linear issue", &visible, 10);
        let second = search("linear issue", &visible, 10);
        assert_eq!(first[0].canonical, "linear/create_issue");
        assert_eq!(
            first.iter().map(|hit| &hit.canonical).collect::<Vec<_>>(),
            second.iter().map(|hit| &hit.canonical).collect::<Vec<_>>()
        );
        assert!(first.iter().all(|hit| hit.canonical != "secret/admin"));
    }
}
