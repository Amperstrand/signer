//! Every feature file must parse. The story runner only counts parsing
//! errors; this reports where they are.
//!
//! And the tags that say a scenario needs a tool must hold. Each names a
//! tool the runner knows, and each scenario that runs a tool which may not
//! be installed carries that tag. The runner leaves a tagged scenario out
//! where its tool is missing; an untagged one, or one with a tag it does
//! not know, would run there and fail without a word about why. This reads
//! the files with the parser the runner reads them with.

use std::path::{Path, PathBuf};

use cucumber::gherkin::{Feature, GherkinEnv};
use signer_stories::world::tool_of_tag;

fn feature_files() -> Vec<PathBuf> {
    let features = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("features");
    let mut files = std::fs::read_dir(&features)
        .expect("the features directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "feature"))
        .collect::<Vec<_>>();
    files.sort();
    files
}

fn parse(file: &Path) -> Feature {
    let text = std::fs::read_to_string(file).expect("a readable feature");
    Feature::parse(&text, GherkinEnv::default())
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

#[test]
fn every_feature_file_parses() {
    let files = feature_files();
    assert!(files.len() >= 5, "feature files are missing");
    for file in &files {
        let parsed = parse(file);
        assert!(
            !parsed.scenarios.is_empty(),
            "{} has no scenarios",
            file.display()
        );
        for scenario in &parsed.scenarios {
            assert!(
                !scenario.steps.is_empty(),
                "{}: '{}' has no steps",
                file.display(),
                scenario.name
            );
        }
    }
}

/// What in a scenario's steps says it runs a tool that may not be
/// installed: the text, and the tag the scenario must then carry.
const RUNS_A_TOOL: &[(&str, &str)] = &[
    ("pkcs11-tool", "needs-pkcs11-tool"),
    ("-provider pkcs11", "needs-openssl-provider"),
    (
        "OpenSSL's PKCS#11 provider is configured",
        "needs-openssl-provider",
    ),
    ("openssl ca configuration", "needs-openssl-provider"),
    ("demo_cert_issue.py", "needs-python-demo"),
];

#[test]
fn every_tool_tag_is_known_and_every_scenario_that_runs_a_tool_is_tagged() {
    let mut found = [false; RUNS_A_TOOL.len()];
    for file in feature_files() {
        for scenario in &parse(&file).scenarios {
            for tag in &scenario.tags {
                if tag.trim_start_matches('@').starts_with("needs-") {
                    assert!(
                        tool_of_tag(tag).is_some(),
                        "{}: '{}' is tagged @{tag}, which names no tool the runner knows",
                        file.display(),
                        scenario.name
                    );
                }
            }
            let steps = scenario
                .steps
                .iter()
                .map(|step| step.value.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            for (i, (text, tag)) in RUNS_A_TOOL.iter().enumerate() {
                if steps.contains(text) {
                    assert!(
                        scenario.tags.iter().any(|owned| owned == tag),
                        "{}: '{}' runs a tool (its steps say \"{text}\") and is not tagged @{tag}",
                        file.display(),
                        scenario.name
                    );
                    found[i] = true;
                }
            }
        }
    }
    for (found, (text, _)) in found.into_iter().zip(RUNS_A_TOOL) {
        assert!(
            found,
            "no scenario's steps say \"{text}\" any more: this row of the table is stale"
        );
    }
}
