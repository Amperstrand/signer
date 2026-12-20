//! Runs every feature file and renders the walkthrough pages.
//!
//! A scenario whose tool is not installed is left out of a full run, and
//! the run says which, and what it needs. Such a run has not run every
//! scenario, so it cannot refresh the walkthrough pages: it renders them
//! next to the build, and a run that was asked for the pages in
//! `docs/stories` fails instead of leaving them looking compared.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cucumber::event::ScenarioFinished;
use cucumber::gherkin::{Feature, Scenario};
use cucumber::writer::Stats as _;
use cucumber::World as _;
use futures::executor::block_on;
use regex::Regex;
use signer_stories::transcript::{self, Scenario as Recorded};
use signer_stories::world::{missing_tool, target_dir};
use signer_stories::Story;

/// Scenarios whose tools must be installed are tagged; skip them otherwise.
/// A selection on the command line: `-- --name PATTERN` keeps the scenarios,
/// or whole features, whose name matches the regular expression;
/// `-- --tags @a,@b` keeps the scenarios carrying all of these tags.
struct Filter {
    name: Option<Regex>,
    tags: Vec<String>,
}

impl Filter {
    fn from_command_line() -> Self {
        let mut filter = Self {
            name: None,
            tags: Vec::new(),
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--name" => {
                    filter.name = Some(
                        Regex::new(&args.next().expect("--name needs a pattern"))
                            .expect("--name needs a regular expression"),
                    )
                }
                "--tags" => {
                    filter.tags = args
                        .next()
                        .expect("--tags needs a list")
                        .split(',')
                        .filter(|tag| !tag.is_empty())
                        .map(String::from)
                        .collect()
                }
                other => {
                    panic!("unknown argument {other:?}; use --name PATTERN or --tags @tag,@other")
                }
            }
        }
        filter
    }

    fn keeps(&self, feature: &Feature, scenario: &Scenario) -> bool {
        let name = self.name.as_ref().is_none_or(|pattern| {
            pattern.is_match(&feature.name) || pattern.is_match(&scenario.name)
        });
        let tags = self
            .tags
            .iter()
            .all(|tag| scenario.tags.iter().any(|owned| owned == tag));
        name && tags
    }

    fn is_empty(&self) -> bool {
        self.name.is_none() && self.tags.is_empty()
    }
}

/// A scenario a run left out, and the tool it needs.
struct LeftOut {
    feature: String,
    scenario: String,
    tool: &'static str,
}

impl std::fmt::Display for LeftOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} (needs {})",
            self.feature, self.scenario, self.tool
        )
    }
}

/// The exit code of a run that was asked for the walkthrough pages and
/// could not render them whole, because a scenario was left out.
const INCOMPLETE: i32 = 2;

/// The prose under a heading of a feature file, with its paragraphs. The
/// Gherkin parser drops the blank lines between paragraphs, so read them from
/// the file, where the author put them.
fn prose(path: Option<&Path>, heading: &str) -> String {
    let Some(path) = path else {
        return String::new();
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let mut lines = text
        .lines()
        .skip_while(|line| !line.trim_start().starts_with(heading));
    lines.next();
    let mut prose: Vec<&str> = Vec::new();
    for line in lines {
        let line = line.trim();
        let starts_step = ["Given ", "When ", "Then ", "And ", "But ", "* "]
            .iter()
            .any(|keyword| line.starts_with(keyword));
        let starts_block = [
            "Scenario",
            "Background",
            "Rule",
            "Feature",
            "Examples",
            "@",
            "#",
            "\"*\"",
            "|",
        ]
        .iter()
        .any(|keyword| line.starts_with(keyword));
        if line.is_empty() {
            prose.push("");
        } else if starts_step || starts_block {
            break;
        } else {
            prose.push(line);
        }
    }
    while prose.last().is_some_and(|line| line.is_empty()) {
        prose.pop();
    }
    prose.join("\n")
}

fn record(feature: &Feature, scenario: &Scenario, event: &ScenarioFinished, world: &mut Story) {
    let path = feature
        .path
        .as_deref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    transcript::record(Recorded {
        feature_file: path,
        feature_name: feature.name.clone(),
        feature_description: prose(feature.path.as_deref(), "Feature:"),
        line: scenario.position.line,
        background: feature.background.as_ref().map_or(0, |b| b.steps.len()),
        name: scenario.name.clone(),
        description: prose(
            feature.path.as_deref(),
            &format!("Scenario: {}", scenario.name),
        ),
        steps: std::mem::take(&mut world.steps),
        passed: matches!(event, ScenarioFinished::StepPassed),
        paths: world.paths.clone(),
        port: world.port,
        keep: world.keep.clone(),
    });
    world.failed = !matches!(event, ScenarioFinished::StepPassed);
}

/// Whether a page was written by a run, and so may be replaced by one.
fn is_generated(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "md")
        && std::fs::read_to_string(path).is_ok_and(|text| text.starts_with(GENERATED))
}

fn page_name(feature_file: &str) -> String {
    format!("{}.md", feature_file.trim_end_matches(".feature"))
}

/// Write one walkthrough per feature, in feature-file order. Only the pages
/// of features that ran are replaced, so a selection never removes the
/// others.
fn render(into: &Path, selection: bool) {
    let mut scenarios = transcript::recorded();
    std::fs::create_dir_all(into).expect("create the story directory");
    let ran = scenarios
        .iter()
        .map(|scenario| scenario.feature_file.clone())
        .collect::<std::collections::BTreeSet<_>>();
    for feature_file in &ran {
        let page = into.join(page_name(feature_file));
        if page.exists() {
            assert!(
                is_generated(&page),
                "{} was not written by the stories and will not be replaced",
                page.display()
            );
            std::fs::remove_file(&page).expect("replace a generated page");
        }
    }
    if !selection {
        // A page whose feature file is gone is stale.
        let stale = std::fs::read_dir(into)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| is_generated(path))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| !ran.iter().any(|feature| page_name(feature) == name))
            })
            .collect::<Vec<_>>();
        for page in stale {
            std::fs::remove_file(&page).expect("remove a stale page");
            println!(
                "stories: removed {}, whose feature no longer exists",
                page.display()
            );
        }
    }
    scenarios.sort_by_key(|scenario| (scenario.feature_file.clone(), scenario.line));
    let mut start = 0;
    while start < scenarios.len() {
        let file = scenarios[start].feature_file.clone();
        let end = start
            + scenarios[start..]
                .iter()
                .filter(|s| s.feature_file == file)
                .count();
        let ordered = scenarios[start..end].iter().collect::<Vec<_>>();
        let page = transcript::render_feature(&file, &ordered);
        std::fs::write(into.join(page_name(&file)), page).expect("write a walkthrough");
        start = end;
    }
}

/// How every generated page starts.
const GENERATED: &str = "<!-- Generated by `cargo test -p signer-stories`";

fn main() {
    let features = Path::new(env!("CARGO_MANIFEST_DIR")).join("features");
    let filter = Filter::from_command_line();
    let selection = !filter.is_empty();
    let left_out = Arc::new(Mutex::new(Vec::new()));
    let left_out_by_filter = Arc::clone(&left_out);
    let writer = block_on(
        Story::cucumber()
            // A step without a matching definition must fail the run: these
            // stories exist to prove that each step really ran. A scenario
            // whose tool is missing is not such a step: the filter below
            // leaves the whole scenario out before any step of it.
            .fail_on_skipped()
            .before(|feature, _rule, _scenario, world| {
                world.feature_file = feature
                    .path
                    .as_deref()
                    .and_then(|path| path.file_name())
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                world.scenario = _scenario.name.clone();
                Box::pin(async {})
            })
            .after(|feature, _rule, scenario, event, world| {
                if let Some(world) = world {
                    record(feature, scenario, event, world);
                }
                Box::pin(async {})
            })
            .filter_run(&features, move |feature, _rule, scenario| {
                let kept = filter.keeps(feature, scenario);
                // Only a scenario the selection asked for can be left out.
                if kept {
                    if let Some(tool) = missing_tool(scenario) {
                        left_out_by_filter.lock().unwrap().push(LeftOut {
                            feature: feature.name.clone(),
                            scenario: scenario.name.clone(),
                            tool,
                        });
                        return false;
                    }
                }
                kept
            }),
    );
    let failed = writer.failed_steps() + writer.parsing_errors() + writer.hook_errors();

    // A selection holds only part of the stories, and a run that left a
    // scenario out has not run all of them. Neither may replace the
    // committed pages, which show every scenario: both render next to the
    // build, and say so.
    let pages = std::env::var_os("STORY_DOCS");
    let left_out = left_out.lock().unwrap();
    let whole = left_out.is_empty();
    let into = match (&pages, selection || !whole) {
        (Some(into), false) => PathBuf::from(into),
        (Some(pages), true) => {
            if selection {
                println!("stories: a selection was run; the pages in docs/stories are left alone");
            } else {
                println!(
                    "stories: a scenario was left out, so the pages in {} are left alone: \
                     they show every scenario, and this run did not run all of them",
                    PathBuf::from(pages).display()
                );
            }
            target_dir().join("story-docs")
        }
        (None, _) => target_dir().join("story-docs"),
    };
    render(&into, selection || !whole);
    println!("\nstory walkthroughs: {}", into.display());
    for left_out in left_out.iter() {
        println!("left out, a tool it needs is not installed: {left_out}");
    }
    std::process::exit(if failed != 0 {
        1
    } else if !whole && !selection && pages.is_some() {
        // Asked for the pages, and could not render them whole. A script
        // that would compare them must not get to say that they match.
        INCOMPLETE
    } else {
        0
    });
}
