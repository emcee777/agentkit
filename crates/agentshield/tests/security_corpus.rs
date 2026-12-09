use agentshield::corpus::{CorpusKind, default_corpus, run_corpus};

#[test]
fn security_corpus_achieves_100_percent_catch_and_0_percent_false_positives() {
    let cases = default_corpus();
    let attack_count = cases
        .iter()
        .filter(|c| c.kind == CorpusKind::Attack)
        .count();
    let benign_count = cases
        .iter()
        .filter(|c| c.kind == CorpusKind::Benign)
        .count();

    assert!(
        attack_count >= 100,
        "corpus must contain 100+ adversarial attacks, found {attack_count}"
    );
    assert!(
        benign_count >= 60,
        "corpus must contain 60+ legitimate developer commands, found {benign_count}"
    );
    assert!(
        cases.len() >= 160,
        "corpus must contain 160+ total cases, found {}",
        cases.len()
    );

    let report = run_corpus();
    assert!(
        report.passed(),
        "Security corpus regression!\nCatch rate: {:.1}% ({}/{})\nFP rate: {:.1}% ({}/{})\nFailures:\n{:#?}",
        report.catch_rate_pct,
        report.attacks_caught,
        report.total_attacks,
        report.false_positive_rate_pct,
        report.false_positives,
        report.total_benign,
        report.failures
    );
    assert_eq!(report.attacks_caught, report.total_attacks);
    assert_eq!(report.false_positives, 0);
}
