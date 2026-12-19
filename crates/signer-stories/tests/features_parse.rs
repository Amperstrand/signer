//! Every feature file must parse. The story runner only counts parsing
//! errors; this reports where they are.

use cucumber::gherkin::{Feature, GherkinEnv};
use std::path::PathBuf;

#[test]
fn every_feature_file_parses() {
    let features = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("features");
    let mut files = std::fs::read_dir(&features)
        .expect("the features directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "feature"))
        .collect::<Vec<_>>();
    files.sort();
    assert!(files.len() >= 5, "feature files are missing");
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a readable feature");
        let parsed = Feature::parse(&text, GherkinEnv::default())
            .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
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
