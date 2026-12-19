//! Every relative link in the front page and under `docs/` must lead to a
//! file that exists and, when it names a heading, to that heading. The
//! documentation is the other half of the stories; this keeps it navigable.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The files a repository has under version control, as far as this test
/// can see without git: everything on disk outside the build directories.
fn markdown_files() -> Vec<PathBuf> {
    let mut files = vec![workspace().join("README.md")];
    files.extend(walk(&workspace().join("docs")));
    files.retain(|path| path.is_file());
    files
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
    out
}

/// The headings of a Markdown file, as GitHub writes their anchors.
fn anchors(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut in_code = false;
    text.lines()
        .filter_map(|line| {
            if line.trim_start().starts_with("```") {
                in_code = !in_code;
                return None;
            }
            if in_code {
                return None;
            }
            let heading = line.trim().strip_prefix('#')?;
            if !heading.starts_with('#') && line.trim() == "#" {
                return None;
            }
            let heading = heading.trim_start_matches('#').trim();
            if heading.starts_with('#') || heading.is_empty() {
                return None;
            }
            Some(
                heading
                    .to_lowercase()
                    .chars()
                    .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-')
                    .collect::<String>()
                    .replace(' ', "-"),
            )
        })
        .collect()
}

/// Targets of the `[text](target)` links in a file, without images and
/// external links.
fn links(path: &Path) -> Vec<(usize, String)> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let bytes = text.as_bytes();
    let mut links = Vec::new();
    let mut at = 0;
    while let Some(open) = text[at..].find("](") {
        let start = at + open;
        if bytes[start] == b'!' || text[..start].ends_with('!') {
            at = start + 2;
            continue;
        }
        let Some(close) = text[start + 2..].find(')') else {
            break;
        };
        let target = &text[start + 2..start + 2 + close];
        let line = text[..start].matches('\n').count() + 1;
        links.push((line, target.to_string()));
        at = start + 2 + close;
    }
    links
}

/// Where a relative link may lead: the path itself (a file or a directory),
/// the same name with `.md` added, or a directory's index.
fn candidates(resolved: &Path) -> [PathBuf; 3] {
    [
        resolved.to_path_buf(),
        resolved.with_extension("md"),
        resolved.join("README.md"),
    ]
}

fn exists(path: &Path) -> bool {
    path.is_file() || path.is_dir()
}

fn is_external(target: &str) -> bool {
    target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
        || target.starts_with('#')
}

#[test]
fn relative_links_resolve() {
    let files = markdown_files();
    assert!(files.len() > 20, "documentation files are missing");
    let mut broken = Vec::new();
    let mut checked = 0;
    for file in &files {
        // `docs/history/` preserves the original reports verbatim.
        if file.components().any(|c| c.as_os_str() == "history") {
            continue;
        }
        let mut cache: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
        for (line, target) in links(file) {
            if is_external(&target) {
                continue;
            }
            checked += 1;
            let (path, anchor) = target.split_once('#').unwrap_or((&target, ""));
            let resolved = file.parent().unwrap().join(path);
            let Some(found) = candidates(&resolved).into_iter().find(|c| exists(c)) else {
                broken.push(format!(
                    "{}:{line}: {target} does not exist",
                    file.strip_prefix(workspace()).unwrap().display()
                ));
                continue;
            };
            if anchor.is_empty() {
                continue;
            }
            let anchors = cache
                .entry(found.clone())
                .or_insert_with(|| anchors(&found));
            // GitHub appends numbers to make anchors unique: `x`, `x-1`, ...
            if !anchors
                .iter()
                .any(|a| a == anchor || a.starts_with(&format!("{anchor}-")))
            {
                broken.push(format!(
                    "{}:{line}: #{anchor} is not a heading of {}",
                    file.strip_prefix(workspace()).unwrap().display(),
                    found.strip_prefix(workspace()).unwrap().display()
                ));
            }
        }
    }
    assert!(checked > 150, "too few links were checked: {checked}");
    assert!(
        broken.is_empty(),
        "{} broken links out of {checked}:\n{}",
        broken.len(),
        broken.join("\n")
    );
}
