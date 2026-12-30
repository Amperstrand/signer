//! The world one scenario owns: a scratch directory, the simulator it
//! started, the tools it runs, and the record of everything that happened.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use trusted_client::{CardClient, SimChild};

use crate::transcript::{Apdu, Audit, Evidence, Run, Step};

/// Everything one scenario owns. Cucumber derives the step wiring and gives
/// each scenario its own `Story`.
#[derive(cucumber::World)]
pub struct Story {
    /// Scratch directory for this scenario.
    pub dir: PathBuf,
    pub sim: Option<SimChild>,
    /// The host's card connection, once a step opened one.
    pub card: Option<CardClient>,
    /// The command that ran last.
    pub last: Option<Run>,
    /// The status word the card answered last.
    pub last_card: Option<u16>,
    /// Length of the result the host fetched with `INS_RESULT_CHUNK`, and
    /// the result itself.
    pub fetched: Option<usize>,
    pub result: Option<Vec<u8>>,
    /// A public key the host read with `INS_PUBKEY`: algorithm and point.
    pub public_key: Option<(u8, Vec<u8>)>,
    pub steps: Vec<Step>,
    /// Paths that differ from run to run, with the placeholder each becomes.
    pub paths: Vec<(String, String)>,
    pub port: Option<u16>,
    /// Literals the walkthrough must show as they are.
    pub keep: Vec<String>,
    /// Values of `<tokens>` in commands.
    pub tokens: BTreeMap<String, String>,
    /// Keep the scratch directory for inspection.
    pub failed: bool,
    /// Feature file and scenario name, for naming pictures.
    pub feature_file: String,
    pub scenario: String,
    /// The review the device last showed.
    pub review: Option<trusted_client::Review>,
    /// The head tag of an audit log a step noted, to compare with later.
    pub head: Option<String>,
    screenshots: usize,
}

/// The repository root.
pub fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The directory cargo builds into. A relative `CARGO_TARGET_DIR` is
/// relative to where cargo was invoked, which the stories cannot know, so
/// the directory that holds the built binaries wins.
pub fn target_dir() -> PathBuf {
    let built = |target: &Path| target.join("debug/trusted-sim").exists();
    let candidates = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(target) => {
            let target = PathBuf::from(target);
            if target.is_absolute() {
                vec![target]
            } else {
                let mut candidates = vec![workspace().join(&target)];
                if let Ok(cwd) = std::env::current_dir() {
                    candidates.push(cwd.join(&target));
                }
                candidates.push(target);
                candidates
            }
        }
        None => Vec::new(),
    };
    let target = candidates
        .into_iter()
        .find(|target| built(target))
        .unwrap_or_else(|| workspace().join("target"));
    std::fs::canonicalize(&target).unwrap_or(target)
}

/// A built artifact, relative to the target directory.
pub fn artifact(relative: &str) -> PathBuf {
    target_dir().join(relative)
}

/// Look a program up on `PATH`.
pub fn installed(program: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
}

/// OpenSSL's PKCS#11 provider, wherever this distribution keeps it.
pub fn openssl_pkcs11_provider() -> Option<PathBuf> {
    let mut directories = Vec::new();
    if let Ok(version) = Command::new("openssl")
        .arg("version")
        .arg("-modulesdir")
        .output()
    {
        if version.status.success() {
            directories.push(String::from_utf8_lossy(&version.stdout).trim().to_string());
        }
    }
    for flag in ["--variable=moduledir", "--variable=libdir"] {
        if let Ok(pkg_config) = Command::new("pkg-config")
            .arg(flag)
            .arg("libcrypto")
            .output()
        {
            if pkg_config.status.success() {
                let directory = String::from_utf8_lossy(&pkg_config.stdout)
                    .trim()
                    .to_string();
                directories.push(directory.clone());
                directories.push(format!("{directory}/ossl-modules"));
            }
        }
    }
    if let Ok(version) = Command::new("openssl").arg("version").arg("-d").output() {
        let dir = String::from_utf8_lossy(&version.stdout);
        if let Some((_, rest)) = dir.split_once("OPENSSLDIR: \"") {
            directories.push(format!("{}/ossl-modules", rest.trim_end_matches("\"\n")));
        }
    }
    directories.push(format!(
        "/usr/lib/{}-linux-gnu/ossl-modules",
        std::env::consts::ARCH
    ));
    directories.extend(["/usr/lib64/ossl-modules", "/usr/lib/ossl-modules"].map(String::from));
    directories
        .into_iter()
        .map(|directory| Path::new(&directory).join("pkcs11.so"))
        .find(|path| path.exists())
}

fn has_pkcs11_tool() -> bool {
    installed("pkcs11-tool").is_some()
}

fn has_openssl_pkcs11_provider() -> bool {
    openssl_pkcs11_provider().is_some()
}

fn has_nak() -> bool {
    installed("nak").is_some()
}

fn python_demo_dependencies() -> bool {
    Command::new("python3")
        .args(["-c", "import cryptography"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// A tool that a tag can say a scenario needs.
struct Tool {
    /// The tag as Gherkin keeps it, without its leading `@`.
    tag: &'static str,
    /// What to call the tool when it is missing.
    name: &'static str,
    /// Whether it is installed.
    present: fn() -> bool,
}

const TOOLS: &[Tool] = &[
    Tool {
        tag: "needs-pkcs11-tool",
        name: "pkcs11-tool",
        present: has_pkcs11_tool,
    },
    Tool {
        tag: "needs-openssl-provider",
        name: "OpenSSL's pkcs11-provider",
        present: has_openssl_pkcs11_provider,
    },
    Tool {
        tag: "needs-nak",
        name: "nak",
        present: has_nak,
    },
    Tool {
        tag: "needs-python-demo",
        name: "Python 3 with the cryptography package",
        present: python_demo_dependencies,
    },
];

/// The tool a tag names, if it is one of the tags that name a tool.
///
/// Gherkin's parser keeps a tag without its leading `@`: `@needs-nak`
/// arrives as `needs-nak`. The tag is accepted in either form, so that the
/// comparison matches whether it is made with what the parser keeps or
/// with what the feature file shows. It used to be made with the `@` on
/// one side only, so no tag ever matched: every tagged scenario ran
/// wherever its tool was missing, and failed there without a word about
/// why.
fn tool_named(tag: &str) -> Option<&'static Tool> {
    let tag = tag.strip_prefix('@').unwrap_or(tag);
    TOOLS.iter().find(|tool| tool.tag == tag)
}

/// What to call the tool a tag names, if it names one.
pub fn tool_of_tag(tag: &str) -> Option<&'static str> {
    tool_named(tag).map(|tool| tool.name)
}

/// The tool a scenario needs and does not have, if any. A full run leaves
/// such a scenario out and says so; without this it would run the
/// scenario, fail it, and say nothing about why.
pub fn missing_tool(scenario: &cucumber::gherkin::Scenario) -> Option<&'static str> {
    scenario
        .tags
        .iter()
        .filter_map(|tag| tool_named(tag))
        .find(|tool| !(tool.present)())
        .map(|tool| tool.name)
}

impl std::fmt::Debug for Story {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Story")
            .field("dir", &self.dir)
            .field("sim", &self.sim.is_some())
            .field("steps", &self.steps.len())
            .field("failed", &self.failed)
            .finish()
    }
}

impl Default for Story {
    fn default() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!("signer-story-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut tokens = BTreeMap::new();
        tokens.insert("tmp".into(), dir.to_string_lossy().into_owned());
        tokens.insert("repo".into(), workspace().to_string_lossy().into_owned());
        tokens.insert(
            "module".into(),
            artifact("debug/libtrusted_pkcs11.so")
                .to_string_lossy()
                .into_owned(),
        );
        tokens.insert("ca-root".into(), "<none>".into());
        Self {
            paths: vec![(dir.to_string_lossy().into_owned(), "<tmp>".into())],
            tokens,
            dir,
            sim: None,
            card: None,
            last: None,
            last_card: None,
            fetched: None,
            result: None,
            public_key: None,
            steps: Vec::new(),
            port: None,
            keep: Vec::new(),
            failed: false,
            feature_file: String::new(),
            scenario: String::new(),
            review: None,
            head: None,
            screenshots: 0,
        }
    }
}

impl Drop for Story {
    fn drop(&mut self) {
        if let Some(sim) = self.sim.as_mut() {
            sim.stop();
        }
        if !self.failed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Story {
    /// Start recording a step.
    pub fn begin(&mut self, step: &cucumber::gherkin::Step) {
        self.steps.push(Step {
            keyword: step.keyword.trim().to_string(),
            text: step.value.clone(),
            evidence: Vec::new(),
        });
    }

    pub fn record(&mut self, evidence: Evidence) {
        self.steps
            .last_mut()
            .expect("a step has begun")
            .evidence
            .push(evidence);
    }

    /// Something a step asserted.
    pub fn check(&mut self, text: impl Into<String>) {
        self.record(Evidence::Check(text.into()));
    }

    /// Prose for the reader.
    pub fn note(&mut self, text: impl Into<String>) {
        self.record(Evidence::Note(text.into()));
    }

    /// A literal the walkthrough must show as it is.
    pub fn keep(&mut self, literal: impl Into<String>) {
        self.keep.push(literal.into());
    }

    /// A value for `<name>` in commands and files.
    pub fn token(&mut self, name: &str, value: impl AsRef<str>) {
        self.tokens.insert(name.into(), value.as_ref().into());
    }

    /// Replace `<tokens>` in a text.
    pub fn expand(&self, text: &str) -> String {
        self.tokens
            .iter()
            .fold(text.to_string(), |out, (name, value)| {
                out.replace(&format!("<{name}>"), value)
            })
    }

    /// Write a file into the scratch directory and record it.
    pub fn write(&mut self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, self.expand(content)).expect("write a story file");
        self.record(Evidence::File {
            name: name.into(),
            content: content.into(),
        });
        path
    }

    /// Start this scenario's own simulator.
    pub fn start_sim(&mut self, auto_approve: bool) -> Result<(), String> {
        let bin = artifact("debug/trusted-sim");
        if !bin.exists() {
            return Err(format!(
                "{} is missing; run `cargo build -p trusted-sim -p signer-cli -p trusted-pkcs11`",
                bin.display()
            ));
        }
        let sim = SimChild::start_with_auto_approve(&bin, None, auto_approve)?;
        let mut args = vec![
            "--card-port".into(),
            "<port>".into(),
            "--fixtures".into(),
            "<sim>/fixtures".into(),
            "--audit".into(),
            "<sim>/audit.jsonl".into(),
        ];
        if auto_approve {
            args.push("--auto-approve".into());
        }
        self.record(Evidence::Command(Run {
            program: "trusted-sim".into(),
            args,
            env: BTreeMap::new(),
            exit: Some(0),
            stdout: format!(
                "trusted-sim: card surface on 127.0.0.1:{}, CA in {}",
                sim.port,
                sim.fixtures_dir.display()
            ),
            stderr: String::new(),
        }));
        self.paths.push((
            sim.fixtures_dir
                .parent()
                .unwrap_or(&sim.fixtures_dir)
                .to_string_lossy()
                .into_owned(),
            "<sim>".into(),
        ));
        self.port = Some(sim.port);
        self.token(
            "ca-root",
            sim.fixtures_dir.join("ca_root.pem").to_string_lossy(),
        );
        self.sim = Some(sim);
        Ok(())
    }

    /// Send a command on the simulator's console, the stand-in for the
    /// device's buttons.
    pub fn console(&mut self, command: &str) -> Result<serde_json::Value, String> {
        let sim = self.sim.as_mut().ok_or("no simulator is running")?;
        let reply = sim.console(command)?;
        self.record_console(vec![command.into()], &reply);
        Ok(reply)
    }

    /// Let `seconds` pass on the device's clock. The simulator's console
    /// moves it forward, and gives the card a tick as it does: on the
    /// firmware the device's timer does both by itself.
    pub fn pass_time(&mut self, seconds: u64) -> Result<serde_json::Value, String> {
        let sim = self.sim.as_mut().ok_or("no simulator is running")?;
        let reply = sim.console_json(serde_json::json!({
            "cmd": "advance-time",
            "ms": seconds * 1000,
        }))?;
        self.record_console(vec!["advance-time".into(), format!("{seconds} s")], &reply);
        Ok(reply)
    }

    /// Keep what a command on the device's console said.
    fn record_console(&mut self, args: Vec<String>, reply: &serde_json::Value) {
        let text = serde_json::to_string_pretty(reply).unwrap_or_default();
        self.record(Evidence::Command(Run {
            program: "device-console".into(),
            args,
            env: BTreeMap::new(),
            exit: Some(0),
            stdout: text,
            stderr: String::new(),
        }));
    }

    /// Capture the simulator's display for the walkthrough. The picture is
    /// written next to the pages only when `STORY_IMAGES` names a directory:
    /// it holds per-run values, so it illustrates rather than gets compared.
    pub fn screenshot(&mut self) -> Result<String, String> {
        if self.sim.is_none() {
            return Err("no simulator is running".into());
        }
        self.screenshots += 1;
        let sim = self.sim.as_mut().ok_or("no simulator is running")?;
        let stem = self.feature_file.trim_end_matches(".feature").to_string();
        let scenario: String = self
            .scenario
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>();
        let scenario = scenario
            .split('-')
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let name = format!("{stem}-{scenario}-{}.png", self.screenshots);
        let path = self.dir.join(&name);
        let reply = sim.console_json(serde_json::json!({
            "cmd": "screenshot",
            "path": path.to_string_lossy(),
        }))?;
        if reply.get("event").and_then(|e| e.as_str()) != Some("screenshot") {
            return Err(format!("screenshot failed: {reply}"));
        }
        if let Some(dir) = std::env::var_os("STORY_IMAGES") {
            let dir = PathBuf::from(dir);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            std::fs::copy(&path, dir.join(&name)).map_err(|e| e.to_string())?;
        }
        Ok(name)
    }

    /// Open the host's card connection to this scenario's simulator.
    pub fn connect_card(&mut self) -> Result<(), String> {
        let sim = self.sim.as_ref().ok_or("no simulator is running")?;
        self.card = Some(sim.card()?);
        Ok(())
    }

    /// The host's card connection, opened on first use. Keeping it open must
    /// not get in the way of a module that logs in over its own connection.
    pub fn card(&mut self) -> Result<&mut CardClient, String> {
        if self.card.is_none() {
            self.connect_card()?;
        }
        Ok(self.card.as_mut().unwrap())
    }

    /// Send an APDU, record the exchange and return the status word.
    pub fn exchange(&mut self, command: Vec<u8>) -> Result<u16, String> {
        self.exchange_data(command).map(|(_, sw)| sw)
    }

    /// Send an APDU, record the exchange and return what the device sent.
    pub fn exchange_data(&mut self, command: Vec<u8>) -> Result<(Vec<u8>, u16), String> {
        let (data, sw) = self.card()?.xch(&command).map_err(|e| e.to_string())?;
        self.last_card = Some(sw);
        self.record(Evidence::Card(Apdu {
            command,
            data: data.clone(),
            sw,
        }));
        Ok((data, sw))
    }

    /// The command that ran last.
    pub fn last(&self) -> &Run {
        self.last.as_ref().expect("no command has run")
    }

    /// Parse the last command's stdout as JSON.
    pub fn json(&self) -> serde_json::Value {
        let stdout = &self.last().stdout;
        let start = stdout.find('{').expect("stdout holds no JSON");
        serde_json::from_str(&stdout[start..]).expect("stdout is valid JSON")
    }

    /// Count the device audit log: the running simulator's, or the one a
    /// command kept with `--evidence-dir <tmp>/evidence`.
    pub fn audit(&self) -> Result<Audit, String> {
        if let Some(sim) = &self.sim {
            // The device writes its log with its first record: a log that
            // does not exist yet holds none.
            return match Audit::read(&sim.audit_path) {
                Err(_) if !sim.audit_path.exists() => Ok(Audit::default()),
                found => found,
            };
        }
        // A command that stopped before reaching the device leaves no audit
        // log, which is the same as a log without records.
        let kept = self.dir.join("evidence/audit.jsonl");
        if kept.exists() {
            Audit::read(&kept)
        } else {
            Ok(Audit::default())
        }
    }

    /// Run a command line: `[NAME=value ...] program [args ...] [2>/dev/null]
    /// [< infile] [> outfile]`. Words are split on whitespace; `<tokens>` are
    /// expanded. Output is recorded either way.
    pub fn run(&mut self, command: &str) -> Run {
        let mut env = BTreeMap::new();
        let mut program = None;
        let mut args = Vec::new();
        let mut quiet = false;
        let mut stdin_file = None;
        let mut stdout_file = None;
        let mut words = command.split_whitespace();
        while let Some(word) = words.next() {
            match word {
                "2>/dev/null" => quiet = true,
                "<" => stdin_file = words.next().map(|w| self.expand(w)),
                ">" => stdout_file = words.next().map(|w| self.expand(w)),
                _ if program.is_none() && is_assignment(word) => {
                    let (key, value) = word.split_once('=').unwrap_or_default();
                    env.insert(key.into(), self.expand(value));
                }
                _ if program.is_none() => program = Some(word),
                _ => args.push(word.to_string()),
            }
        }
        let program = program.expect("a command line has a program");
        // Only a command that loads the module needs the simulator's address.
        let loads_module = command.contains("<module>") || command.contains("openssl.cnf");
        if let (Some(sim), true) = (&self.sim, loads_module) {
            env.insert("SIGNER_SIM_PORT".into(), sim.port.to_string());
            env.insert(
                "SIGNER_SIM_FIXTURES".into(),
                sim.fixtures_dir.to_string_lossy().into_owned(),
            );
        }
        let path = match program {
            "signer-cli" => artifact("debug/signer-cli"),
            "trusted-sim" => artifact("debug/trusted-sim"),
            name if name.contains('/') => {
                let path = PathBuf::from(self.expand(name));
                if path.is_absolute() {
                    path
                } else {
                    self.dir.join(path)
                }
            }
            name => installed(name).unwrap_or_else(|| PathBuf::from(name)),
        };
        let run = if !path.exists() {
            Run {
                program: program.into(),
                args,
                env,
                exit: None,
                stdout: String::new(),
                stderr: String::new(),
            }
        } else {
            let expanded: Vec<String> = args.iter().map(|arg| self.expand(arg)).collect();
            let mut child = Command::new(&path);
            child
                .args(&expanded)
                .envs(&env)
                .current_dir(&self.dir)
                .stdout(Stdio::piped());
            if quiet {
                child.stderr(Stdio::null());
            } else {
                child.stderr(Stdio::piped());
            }
            if let Some(file) = stdin_file {
                child.stdin(Stdio::from(std::fs::File::open(file).expect("stdin file")));
            } else {
                child.stdin(Stdio::null());
            }
            let output = child.output().expect("start the command");
            if let Some(file) = &stdout_file {
                std::fs::write(file, &output.stdout).expect("write redirected stdout");
            }
            Run {
                program: program.into(),
                args,
                env,
                exit: output.status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        };
        // A command that kept evidence of its own supplies the CA root.
        let kept = self.dir.join("evidence/ca_root.pem");
        if kept.exists() {
            self.token("ca-root", kept.to_string_lossy());
        }
        self.record(Evidence::Command(run.clone()));
        self.last = Some(run.clone());
        run
    }
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((key, _)) => {
            !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '%' || c == '.')
        }
        None => false,
    }
}
