//! What a story run shows: what each step recorded, and the Markdown it
//! renders into.
//!
//! A passing run of `cargo test -p signer-stories` renders one walkthrough per
//! feature file. Values that differ from run to run (keys, ports, times) are
//! replaced by placeholders, so the rendered walkthrough is the same for every
//! run and can be committed as documentation and checked against a fresh run.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use regex::Regex;

/// One command a step ran, as the walkthrough shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// `None` when the program is not installed.
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// One exchange with the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apdu {
    pub command: Vec<u8>,
    pub data: Vec<u8>,
    pub sw: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    Command(Run),
    Card(Apdu),
    /// Prose for the reader; may contain Markdown.
    Note(String),
    /// Something a step asserted.
    Check(String),
    /// A file a step wrote.
    File {
        name: String,
        content: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The keyword as written in the feature file (`Given`, `And`, ...).
    pub keyword: String,
    pub text: String,
    pub evidence: Vec<Evidence>,
}

/// A scenario as it ran, with everything its steps recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// Feature file name, without directories.
    pub feature_file: String,
    pub feature_name: String,
    pub feature_description: String,
    /// Line the scenario starts on in the feature file.
    pub line: usize,
    /// How many of the recorded steps are the feature's background, which
    /// every scenario runs first.
    pub background: usize,
    pub name: String,
    pub description: String,
    pub steps: Vec<Step>,
    pub passed: bool,
    /// Paths that differ from run to run, with the placeholder each becomes.
    pub paths: Vec<(String, String)>,
    pub port: Option<u16>,
    /// Literals that must stay visible although a rule would replace them.
    pub keep: Vec<String>,
}

static SCENARIOS: Mutex<Vec<Scenario>> = Mutex::new(Vec::new());

/// Keep a finished scenario for the walkthroughs.
pub fn record(scenario: Scenario) {
    SCENARIOS.lock().unwrap().push(scenario);
}

/// The scenarios recorded so far, in the order they finished.
pub fn recorded() -> Vec<Scenario> {
    std::mem::take(&mut *SCENARIOS.lock().unwrap())
}

/// The device audit log, counted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Audit {
    pub sign: usize,
    pub approved: usize,
    pub refused: usize,
    pub wrong_pin: usize,
    pub locked: usize,
    /// A login the idle bound ended (`expire` / `idle`).
    pub idle: usize,
    /// A session its own bound ended (`expire` / `timeout`).
    pub timed_out: usize,
}

impl Audit {
    /// Count the records of an audit log file.
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("read audit log {}: {e}", path.display()))?;
        Self::count(&text)
    }

    /// Count the records of an audit log's text. Every line has to be one
    /// JSON record: a line that is not one is an error, never a record to
    /// pass over.
    pub fn count(text: &str) -> Result<Self, String> {
        let mut audit = Self::default();
        for (index, line) in text.lines().enumerate() {
            let record: serde_json::Value = serde_json::from_str(line)
                .map_err(|e| format!("audit log line {}: not one JSON record: {e}", index + 1))?;
            let is = |op: &str| usize::from(record["op"] == op);
            let decision = record["decision"].as_str().unwrap_or_default();
            audit.sign += is("sign");
            audit.approved += is("approve");
            audit.refused += usize::from(decision.starts_with("reject"));
            audit.wrong_pin += usize::from(decision == "pin-wrong");
            audit.locked += usize::from(decision == "pin-locked");
            audit.idle += usize::from(record["op"] == "expire" && decision == "idle");
            audit.timed_out += usize::from(record["op"] == "expire" && decision == "timeout");
        }
        Ok(audit)
    }

    /// What the log holds, in words.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        for (count, what) in [
            (self.sign, "signing operation"),
            (self.approved, "approval"),
            (self.refused, "refusal"),
            (self.wrong_pin, "wrong PIN"),
            (self.locked, "lockout"),
            (self.idle, "idle timeout"),
            (self.timed_out, "session timeout"),
        ] {
            if count > 0 {
                parts.push(format!(
                    "{count} {what}{}",
                    if count == 1 { "" } else { "s" }
                ));
            }
        }
        if parts.is_empty() {
            "no records".into()
        } else {
            parts.join(", ")
        }
    }
}

struct Patterns {
    pem: Regex,
    bech32: Regex,
    certificate_time: Regex,
    iso_time: Regex,
    created_at: Regex,
    epoch_ms: Regex,
    serial: Regex,
    der_lengths: Regex,
    certificate_len: Regex,
    epoch: Regex,
    hex: Regex,
    // Later versions of `pkcs11-tool` print the token's URI, and each
    // object's; earlier ones print none.
    pkcs11_uri: Regex,
    // ... and name the curve of a public key where earlier ones gave only
    // its OID.
    pkcs11_curve: Regex,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| Patterns {
    pem: Regex::new(r"(?s)-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----").unwrap(),
    bech32: Regex::new(r"\b(npub|note|nsec)1[02-9ac-hj-np-z]{6,}\b").unwrap(),
    certificate_time: Regex::new(r"\b[A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2} \d{4} GMT\b")
        .unwrap(),
    iso_time: Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b").unwrap(),
    created_at: Regex::new(r#"("created_at"\s*:\s*|Created = )\d{10}\b"#).unwrap(),
    epoch_ms: Regex::new(r"\b1[6-9]\d{11}\b").unwrap(),
    serial: Regex::new(r"(?i)\bserial(?:_number)?[=:]\s*\S+").unwrap(),
    // `openssl asn1parse` offsets and lengths move with the signature.
    der_lengths: Regex::new(r"\d+:d=\d+\s+hl=\d+\s+l=\s*\d+").unwrap(),
    certificate_len: Regex::new(r#"("certificate_len":\s*)\d+"#).unwrap(),
    // Seconds since the epoch, as the device reports `created_at`.
    epoch: Regex::new(r"\b1[6-9]\d{8}\b").unwrap(),
    hex: Regex::new(r"\b(?:0x)?[0-9a-fA-F]{16,}\b").unwrap(),
    pkcs11_uri: Regex::new(r"(?m)^[ \t]*uri[ \t]*:[ \t]*pkcs11:[^\n]*\n?").unwrap(),
    pkcs11_curve: Regex::new(r#"\("[^"]*" OID:"([0-9.]+)"\)"#).unwrap(),
});

/// A private-use pair that shields kept literals from the other rules.
const SHIELD: (char, char) = ('\u{E000}', '\u{E001}');

/// OpenSSL's one-line names, as its current versions print them.
///
/// Up to 3.0 it put spaces around the `=` inside a name (`CN = router`);
/// later versions do not (`CN=router`). A page must not depend on which
/// one ran, so a line that starts with `subject=` or `issuer=` is written
/// the new way. A step that looks for a name in OpenSSL's output looks
/// through this too.
pub fn openssl_names(text: &str) -> String {
    static ATTRIBUTE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b([A-Za-z]+) *= *").unwrap());
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let named = trimmed.starts_with("subject=") || trimmed.starts_with("issuer=");
        let line = if named {
            ATTRIBUTE.replace_all(line, "$1=").into_owned()
        } else {
            line.to_string()
        };
        out.push_str(&line);
    }
    out
}

/// `pkcs11-tool`'s name of a certificate's subject or issuer, whichever of
/// its versions printed it.
///
/// Up to 0.25 it printed the parts of the name in the order the certificate
/// has them and with spaces (`O = Trusted Terminal Test CA, CN = ...`);
/// later versions print them reversed and without the spaces. A page must
/// not depend on the version, and the two orders cannot be told apart once
/// printed, so the parts are written without spaces and sorted:
/// `CN=Trusted Terminal Test CA,O=Trusted Terminal Test CA`.
pub fn pkcs11_names(text: &str) -> String {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^(?P<head>\s*(?:subject|issuer):\s+DN:\s*)(?P<name>[^\n]+)$").unwrap()
    });
    static SPACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*=\s*").unwrap());
    NAME.replace_all(text, |groups: &regex::Captures<'_>| {
        let mut parts = groups["name"]
            .split(',')
            .map(|part| SPACES.replace_all(part.trim(), "="))
            .collect::<Vec<_>>();
        parts.sort();
        format!("{}{}", &groups["head"], parts.join(","))
    })
    .into_owned()
}

/// Replace per-run values with placeholders.
pub fn normalize(
    text: &str,
    paths: &[(String, String)],
    port: Option<u16>,
    keep: &[String],
) -> String {
    // 1. Shield the literals that must stay visible.
    let mut kept: Vec<String> = Vec::new();
    let mut shielded = String::with_capacity(text.len());
    let mut rest = text;
    'outer: while !rest.is_empty() {
        for literal in keep.iter().filter(|literal| !literal.is_empty()) {
            if let Some(at) = rest.find(literal.as_str()) {
                shielded.push_str(&rest[..at]);
                kept.push(literal.clone());
                let _ = write!(shielded, "{}{}{}", SHIELD.0, kept.len() - 1, SHIELD.1);
                rest = &rest[at + literal.len()..];
                continue 'outer;
            }
        }
        shielded.push_str(rest);
        break;
    }

    // 2. Replace per-run values.
    let mut out = shielded;
    for (path, placeholder) in paths.iter().filter(|(path, _)| !path.is_empty()) {
        out = out.replace(path.as_str(), placeholder);
    }
    if let Some(port) = port {
        // Only as a whole number: a port is never part of a longer one.
        let number = Regex::new(&format!(r"\b{port}\b")).unwrap();
        out = number.replace_all(&out, "<port>").into_owned();
    }
    let p = &*PATTERNS;
    out = p.pem.replace_all(&out, "<PEM>").into_owned();
    out = p.bech32.replace_all(&out, "<$1>").into_owned();
    out = p.certificate_time.replace_all(&out, "<time>").into_owned();
    out = p.iso_time.replace_all(&out, "<time>").into_owned();
    out = p.created_at.replace_all(&out, "${1}<now>").into_owned();
    out = openssl_names(&out);
    out = p.pkcs11_uri.replace_all(&out, "").into_owned();
    out = pkcs11_names(&out);
    out = p.pkcs11_curve.replace_all(&out, "(OID $1)").into_owned();
    out = p.epoch_ms.replace_all(&out, "<ms>").into_owned();
    out = p
        .serial
        .replace_all(&out, |groups: &regex::Captures<'_>| {
            let separator = groups[0]
                .split_once('=')
                .map(|_| "serial=")
                .unwrap_or("serial: ");
            format!("{separator}<serial>")
        })
        .into_owned();
    out = p.der_lengths.replace_all(&out, "<offsets>").into_owned();
    out = p
        .certificate_len
        .replace_all(&out, "${1}<length>")
        .into_owned();
    out = p.epoch.replace_all(&out, "<now>").into_owned();
    out = p.hex.replace_all(&out, "<hex>").into_owned();

    // 3. Put the kept literals back.
    for (index, literal) in kept.iter().enumerate() {
        out = out.replace(&format!("{}{index}{}", SHIELD.0, SHIELD.1), literal);
    }
    out
}

impl Scenario {
    fn normalize(&self, text: &str) -> String {
        normalize(text, &self.paths, self.port, &self.keep)
    }
}

/// The most lines a walkthrough shows from one output; the rest is elided.
const MAX_LINES: usize = 160;

fn clip(text: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    if lines.len() > MAX_LINES {
        let hidden = lines.len() - MAX_LINES;
        lines.truncate(MAX_LINES);
        lines.push(format!("... {hidden} more lines"));
    }
    lines.join("\n").trim_end().to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A link target within a page.
fn anchor(title: &str) -> String {
    let slug: String = title
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let mut slug = slug;
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    slug.trim_matches('-').to_string()
}

fn code_block(language: &str, body: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "```{language}");
    let _ = writeln!(out, "{}", clip(body));
    let _ = writeln!(out, "```\n");
    out
}

fn render_command(run: &Run, scenario: &Scenario) -> String {
    if run.exit.is_none() {
        return "_not installed, skipped_\n".into();
    }
    let mut out = String::new();
    if run.exit != Some(0) {
        let _ = writeln!(out, "_exits with status {}_", run.exit.unwrap_or_default());
    }
    let mut line = String::new();
    for (key, value) in &run.env {
        let _ = write!(line, "{key}={} ", scenario.normalize(value));
    }
    let _ = write!(line, "{}", run.program);
    for arg in &run.args {
        let _ = write!(line, " {}", scenario.normalize(arg));
    }
    let mut body = format!("$ {line}\n");
    let stdout = scenario.normalize(&run.stdout);
    let stderr = scenario.normalize(&run.stderr);
    if !stdout.trim().is_empty() {
        let _ = write!(body, "{stdout}");
        if !stdout.ends_with('\n') {
            body.push('\n');
        }
    }
    if !stderr.trim().is_empty() {
        let _ = write!(body, "{stderr}");
        if !stderr.ends_with('\n') {
            body.push('\n');
        }
    }
    out.push_str(&code_block("console", &body));
    out
}

fn render_card(card: &Apdu) -> String {
    let header = &card.command[..card.command.len().min(5)];
    let mut body = format!(">> {}", hex(header));
    if card.command.len() > 5 {
        let _ = write!(body, "   ({} bytes of data)", card.command.len() - 5);
    }
    let _ = write!(body, "\n<< SW {:04X}", card.sw);
    if !card.data.is_empty() {
        let _ = write!(body, "   ({} bytes)", card.data.len());
    }
    code_block("text", &body)
}

/// Render one feature file's walkthrough from its scenarios, in file order.
pub fn render_feature(feature_file: &str, scenarios: &[&Scenario]) -> String {
    let first = scenarios[0];
    let feature_path = format!("crates/signer-stories/features/{feature_file}");
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<!-- Generated by `cargo test -p signer-stories` from `{feature_path}`.\n\
         Do not edit: change the feature file or a step, then run scripts/story-docs.sh. -->\n"
    );
    let _ = writeln!(out, "# {}\n", first.feature_name);
    if !first.feature_description.is_empty() {
        let _ = writeln!(out, "{}\n", paragraph(&first.feature_description));
    }
    let _ = writeln!(
        out,
        "_Source: [{feature_file}](../../{feature_path}) · \
         [step definitions](../../crates/signer-stories/src/steps.rs)_\n"
    );
    let _ = writeln!(out, "| Scenario | Result |");
    let _ = writeln!(out, "|---|---|");
    for scenario in scenarios {
        let result = if scenario.passed { "passed" } else { "FAILED" };
        let _ = writeln!(
            out,
            "| [{}](#{}) | {result} |",
            scenario.name,
            anchor(&scenario.name)
        );
    }
    let _ = writeln!(out);
    let background = first.background.min(first.steps.len());
    if background > 0 {
        let _ = writeln!(out, "## Before each scenario\n");
        for step in &first.steps[..background] {
            render_step(&mut out, step, first);
        }
    }
    for scenario in scenarios {
        let _ = writeln!(out, "## {}\n", scenario.name);
        if !scenario.description.is_empty() {
            let _ = writeln!(out, "{}\n", paragraph(&scenario.description));
        }
        if background > 0 {
            let _ = writeln!(
                out,
                "_The steps under [before each scenario](#before-each-scenario) ran first._\n"
            );
        }
        let own = scenario.steps.len().min(background)..scenario.steps.len();
        for step in &scenario.steps[own] {
            render_step(&mut out, step, scenario);
        }
    }
    collapse_blank_lines(out)
}

/// Keep the blank lines that separate paragraphs of a description.
fn paragraph(description: &str) -> String {
    description
        .split("\n\n")
        .map(str::trim)
        .filter(|paragraph| !paragraph.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn collapse_blank_lines(text: String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            blank = true;
            continue;
        }
        if blank && !out.is_empty() {
            out.push('\n');
        }
        blank = false;
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn render_step(out: &mut String, step: &Step, scenario: &Scenario) {
    let _ = writeln!(out, "**{}** {}\n", step.keyword, step.text);
    let mut checks = Vec::new();
    for evidence in &step.evidence {
        match evidence {
            Evidence::Command(run) => out.push_str(&render_command(run, scenario)),
            Evidence::Card(card) => out.push_str(&render_card(card)),
            Evidence::Note(text) => {
                let _ = writeln!(out, "{}\n", scenario.normalize(text));
            }
            Evidence::Check(text) => checks.push(scenario.normalize(text)),
            Evidence::File { name, content } => {
                let language = match name.rsplit('.').next() {
                    Some("json") => "json",
                    Some("cnf") => "ini",
                    _ => "text",
                };
                let _ = writeln!(
                    out,
                    "`{name}`:\n{}",
                    code_block(language, &scenario.normalize(content))
                );
            }
        }
    }
    for check in checks {
        let _ = writeln!(out, "- ✓ {check}");
    }
    let _ = writeln!(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalize_plain(text: &str) -> String {
        normalize(text, &[], None, &[])
    }

    #[test]
    fn openssl_names_read_the_same_whichever_version_printed_them() {
        let old = "subject=CN = router-001.lab.invalid\nissuer=O = Trusted Terminal Test CA, CN = Trusted Terminal Test CA\nnotBefore=Dec 19 17:52:03 2026 GMT\n";
        let new = "subject=CN=router-001.lab.invalid\nissuer=O=Trusted Terminal Test CA, CN=Trusted Terminal Test CA\nnotBefore=Dec 19 17:52:03 2026 GMT\n";
        assert_eq!(openssl_names(old), new);
        assert_eq!(openssl_names(new), new);
        // Only OpenSSL's name lines: other text keeps its spacing.
        let other = "O = the letter O, and x = y\nissuer: not this form\n";
        assert_eq!(openssl_names(other), other);
        assert_eq!(openssl_names(""), "");
        assert!(openssl_names("issuer=CN = a\n").ends_with('\n'));
    }

    #[test]
    fn pkcs11_tool_reads_the_same_whichever_version_printed_it() {
        let old = concat!(
            "  serial num         : SIM1\n",
            "  pin min/max        : 4/8\n",
            "Certificate Object; type = X.509 cert\n",
            "  subject:    DN: O = Trusted Terminal Test CA, CN = Trusted Terminal Test CA\n",
            "  ID:         01\n",
            "  EC_PARAMS:  06082a8648ce3d030107 (OID 1.2.840.10045.3.1.7)\n",
        );
        let new = concat!(
            "  serial num         : SIM1\n",
            "  pin min/max        : 4/8\n",
            "  uri                : pkcs11:model=trusted-sim;manufacturer=Amperstrand;serial=SIM1\n",
            "Certificate Object; type = X.509 cert\n",
            "  subject:    DN: CN=Trusted Terminal Test CA,O=Trusted Terminal Test CA\n",
            "  ID:         01\n",
            "  uri:        pkcs11:model=trusted-sim;manufacturer=Amperstrand;serial=SIM1\n",
            "  EC_PARAMS:  06082a8648ce3d030107 (\"prime256v1\" OID:\"1.2.840.10045.3.1.7\")\n",
        );
        let expected = concat!(
            "  serial num         : SIM1\n",
            "  pin min/max        : 4/8\n",
            "Certificate Object; type = X.509 cert\n",
            "  subject:    DN: CN=Trusted Terminal Test CA,O=Trusted Terminal Test CA\n",
            "  ID:         01\n",
            "  EC_PARAMS:  <hex> (OID 1.2.840.10045.3.1.7)\n",
        );
        assert_eq!(normalize_plain(old), expected);
        assert_eq!(normalize_plain(new), expected);
        // A URI that is not pkcs11-tool's listing is left alone.
        assert_eq!(
            normalize_plain("uri: https://example.com\n"),
            "uri: https://example.com\n"
        );
    }

    #[test]
    fn per_run_values_become_placeholders() {
        let text = concat!(
            "npub1y3jnatzrgjyqqtxqdwlm0ug0uxyerc6lnljrqtd75mfr20wq4vwqskmn49\n",
            "notBefore=Dec 19 17:52:03 2026 GMT\n",
            "2026-12-19T17:52:03Z\n",
            "\"created_at\": 1797702756\n",
            "serial=01571B6C19464138B8\n",
            "sha256 53d2280d23b40240…\n",
            "ts 1797702756321\n",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            "plain text stays"
        );
        assert_eq!(
            normalize_plain(text),
            concat!(
                "<npub>\n",
                "notBefore=<time>\n",
                "<time>\n",
                "\"created_at\": <now>\n",
                "serial=<serial>\n",
                "sha256 <hex>…\n",
                "ts <ms>\n",
                "<PEM>\n",
                "plain text stays"
            )
        );
    }

    #[test]
    fn paths_ports_and_kept_literals() {
        let paths = vec![("/tmp/signer-story-9".to_string(), "<tmp>".to_string())];
        let port = Some(7460);
        let digest = "00".repeat(31) + "01";
        let text = format!("/tmp/signer-story-9/msg 127.0.0.1:7460 {digest} 17460");
        assert_eq!(
            normalize(&text, &paths, port, std::slice::from_ref(&digest)),
            format!("<tmp>/msg 127.0.0.1:<port> {digest} 17460")
        );
    }

    #[test]
    fn audit_records_are_counted() {
        let log = concat!(
            "{\"op\":\"auth\",\"decision\":\"pin-ok\"}\n",
            "{\"op\":\"begin\",\"decision\":\"accepted\"}\n",
            "{\"op\":\"approve\",\"decision\":\"approved\"}\n",
            "{\"op\":\"sign\",\"decision\":\"approved\",\"signing\":\"ok\"}\n",
            "{\"op\":\"fail\",\"decision\":\"reject:policy\"}\n",
            "{\"op\":\"auth\",\"decision\":\"pin-wrong\"}\n",
            "{\"op\":\"auth\",\"decision\":\"pin-locked\"}\n",
            "{\"op\":\"expire\",\"decision\":\"idle\"}\n",
            "{\"op\":\"expire\",\"decision\":\"timeout\"}\n",
        );
        let audit = Audit::count(log).unwrap();
        assert_eq!(audit.sign, 1);
        assert_eq!(audit.approved, 1);
        assert_eq!(audit.refused, 1);
        assert_eq!(audit.wrong_pin, 1);
        assert_eq!(audit.locked, 1);
        assert_eq!(
            audit.describe(),
            "1 signing operation, 1 approval, 1 refusal, 1 wrong PIN, 1 lockout, \
             1 idle timeout, 1 session timeout"
        );
        assert_eq!(Audit::default().describe(), "no records");
    }

    #[test]
    fn a_line_that_is_not_a_json_record_is_an_error() {
        // A word standing for "none" outside quotes is what the log used to
        // hold; it must not be counted as a record.
        let log = "{\"op\":\"auth\",\"decision\":\"pin-ok\",\"key_id\":none}\n";
        let error = Audit::count(log).unwrap_err();
        assert!(
            error.starts_with("audit log line 1: not one JSON record"),
            "{error}"
        );
        assert!(Audit::count("").unwrap() == Audit::default());
    }

    fn scenario(background: usize, steps: Vec<Step>) -> Scenario {
        Scenario {
            feature_file: "example.feature".into(),
            feature_name: "Example".into(),
            feature_description: "First paragraph.\n\nSecond paragraph.".into(),
            line: 3,
            name: "First".into(),
            description: String::new(),
            steps,
            passed: true,
            paths: Vec::new(),
            port: None,
            keep: Vec::new(),
            background,
        }
    }

    fn step(keyword: &str, text: &str, evidence: Vec<Evidence>) -> Step {
        Step {
            keyword: keyword.into(),
            text: text.into(),
            evidence,
        }
    }

    #[test]
    fn a_walkthrough_shows_the_background_once_and_collapses_blank_lines() {
        let run = |stdout: &str| {
            Evidence::Command(Run {
                program: "tool".into(),
                args: Vec::new(),
                env: BTreeMap::new(),
                exit: Some(0),
                stdout: stdout.into(),
                stderr: String::new(),
            })
        };
        let mut first = scenario(
            1,
            vec![
                step("Given", "a thing", vec![run("shared\n\n\n")]),
                step(
                    "When",
                    "I look",
                    vec![run("first"), Evidence::Check("it works".into())],
                ),
            ],
        );
        first.name = "First".into();
        let mut second = scenario(
            1,
            vec![
                step("Given", "a thing", vec![run("shared")]),
                step("When", "I look", vec![run("second\n\n")]),
            ],
        );
        second.name = "Second".into();
        second.line = 9;
        let page = render_feature("example.feature", &[&first, &second]);
        assert_eq!(page.matches("**Given** a thing").count(), 1, "{page}");
        assert!(page.contains("## Before each scenario"));
        assert!(page.contains("ran first._"));
        assert!(page.contains("First paragraph.\n\nSecond paragraph."));
        assert!(page.contains("- ✓ it works"));
        assert!(!page.contains("\n\n\n"), "{page}");
        assert!(page.ends_with("```\n"));
    }

    #[test]
    fn anchors_are_stable_slugs() {
        assert_eq!(
            anchor("Sign a note, and check it"),
            "sign-a-note-and-check-it"
        );
    }
}
