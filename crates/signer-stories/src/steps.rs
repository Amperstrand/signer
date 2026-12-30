//! The steps the feature files are written with.
//!
//! `When I run "..."` runs a command line as a user would type it and records
//! it for the walkthrough; the `Then` steps assert on what came back and
//! record what they checked. A value in `/.../` is a regular expression;
//! anything else must match exactly.

use std::path::Path;

use cucumber::{given, then, when};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use trusted_client::{
    apdu, APP_CA_ISSUANCE, APP_NOSTR_EVENT, APP_RAW_DIGEST, INS_BEGIN, INS_CHUNK, INS_COMMIT,
    INS_DEAUTH, INS_PUBKEY, INS_REVIEW, INS_SELECT, INS_VERIFY, MECH_ECDSA_PREHASHED,
    MECH_ECDSA_SHA256, MECH_SCHNORR_BIP340, PROFILE_AID, SIM_PIN, SW_OK,
};

use crate::transcript::{Apdu, Audit, Evidence};
use crate::world::{artifact, installed, openssl_pkcs11_provider, Story};

/// Does `actual` satisfy `expected`?
fn satisfies(expected: &str, actual: &str) -> bool {
    if expected.len() > 1 && expected.starts_with('/') && expected.ends_with('/') {
        Regex::new(&expected[1..expected.len() - 1])
            .expect("a valid expression")
            .is_match(actual)
    } else {
        expected == actual
    }
}

/// Does `haystack` hold `needle`? A `/.../` needle is a regular expression.
fn holds(needle: &str, haystack: &str) -> bool {
    if needle.len() > 1 && needle.starts_with('/') && needle.ends_with('/') {
        Regex::new(&needle[1..needle.len() - 1])
            .expect("a valid expression")
            .is_match(haystack)
    } else {
        haystack.contains(needle)
    }
}

/// Follow a path such as `event.tags` or `review[2].value` into JSON.
fn at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for part in path.split('.') {
        let (name, indexes) = part.split_once('[').unwrap_or((part, ""));
        if !name.is_empty() {
            current = current.get(name)?;
        }
        for index in indexes
            .trim_end_matches(']')
            .split("][")
            .filter(|s| !s.is_empty())
        {
            current = current.get(index.parse::<usize>().ok()?)?;
        }
    }
    Some(current)
}

/// A JSON value as a string, for comparison with a table cell.
fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The rows of a step's two-column table. A Gherkin data table has no
/// header row: every row is data. This used to skip the first row as if it
/// were one, so in every story the first thing each table said went
/// unchecked, and the walkthrough showed one check fewer than the table
/// had rows, without saying so.
fn rows(step: &cucumber::gherkin::Step) -> impl Iterator<Item = (&str, &str)> {
    step.table
        .as_ref()
        .expect("the step has a table")
        .rows
        .iter()
        .map(|row| {
            (
                row[0].as_str(),
                row.get(1).map(String::as_str).unwrap_or(""),
            )
        })
}

/// Every row of a step's single-column table, which has no header.
fn column(step: &cucumber::gherkin::Step) -> impl Iterator<Item = &str> {
    step.table
        .as_ref()
        .expect("the step has a table")
        .rows
        .iter()
        .map(|row| row[0].trim())
}

/// The last command, failing the step with its output when its status differs.
fn expect_status(w: &Story, status: i32) {
    let run = w.last();
    assert_eq!(
        run.exit,
        Some(status),
        "the command did not exit with {status}:\n{}",
        run.stderr
    );
}

/// DER `SubjectPublicKeyInfo` for an uncompressed P-256 point.
fn subject_public_key_info(point: &[u8]) -> Vec<u8> {
    const HEADER: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
    let mut spki = unhex(HEADER);
    spki.extend_from_slice(point);
    spki
}

// ------------------------------------------------------------------ given

#[given(expr = "the simulator is running")]
async fn sim_running(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    w.start_sim(false).unwrap_or_else(|e| panic!("{e}"));
}

#[given(expr = "the simulator is running with automatic approval")]
async fn sim_auto_approving(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    w.start_sim(true).unwrap_or_else(|e| panic!("{e}"));
    w.note(
        "PKCS#11 has no approval step, so the simulator approves by itself here. \
         That is a simulator-only mode; a hardware signer never does this.",
    );
}

#[given(expr = "an unsigned Nostr event saying {string}")]
async fn nostr_event(w: &mut Story, step: &cucumber::gherkin::Step, content: String) {
    w.begin(step);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let event = json!({
        "pubkey": "00".repeat(32),
        "created_at": now,
        "kind": 1,
        "tags": [["t", "signer"]],
        "content": content,
    });
    w.write("event.json", &serde_json::to_string_pretty(&event).unwrap());
    w.note(
        "`pubkey` is a placeholder: the device signs only for its own key, \
         which `--set-pubkey` fills in.",
    );
}

fn change_event(w: &mut Story, field: &str, value: Value) {
    let event: Value =
        serde_json::from_str(&std::fs::read_to_string(w.dir.join("event.json")).unwrap()).unwrap();
    let mut event = event;
    event[field] = value;
    w.write("event.json", &serde_json::to_string_pretty(&event).unwrap());
}

#[given(expr = "an unsigned Nostr event of kind {int}")]
async fn nostr_event_kind(w: &mut Story, step: &cucumber::gherkin::Step, kind: u64) {
    w.begin(step);
    change_event(w, "kind", json!(kind));
    w.note("The device policy allows kind 1 (a text note) only.");
}

#[given(expr = "an unsigned Nostr event with a timestamp of {int}")]
async fn nostr_event_stale(w: &mut Story, step: &cucumber::gherkin::Step, created_at: u64) {
    w.begin(step);
    change_event(w, "created_at", json!(created_at));
    w.note("The device policy allows `created_at` within 300 seconds of its own clock.");
}

/// The request the signer accepts: an EC P-256 key and ecdsa-with-SHA256,
/// made with the standard tool.
#[given(expr = "a certificate request for {string}")]
async fn certificate_request(w: &mut Story, step: &cucumber::gherkin::Step, host: String) {
    w.begin(step);
    w.run(&format!(
        "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
         -keyout <tmp>/request.key -subj /CN={host} \
         -addext subjectAltName=DNS:{host} -addext keyUsage=digitalSignature \
         -out <tmp>/request.pem 2>/dev/null"
    ));
    expect_status(w, 0);
    w.run("openssl req -in <tmp>/request.pem -outform DER -out <tmp>/request.csr");
    w.run("openssl req -in <tmp>/request.pem -noout -subject");
}

/// A committed request, so that its length on the wire is always the same.
#[given(expr = "the certificate request from the fixtures")]
async fn fixture_certificate_request(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let request = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/router-001.lab.invalid.csr.der"),
    )
    .expect("the committed certificate request");
    std::fs::write(w.dir.join("request.csr"), request).unwrap();
    w.note("The request is committed with the stories, so that what goes over the wire is always the same; see `fixtures/README.md`.");
    w.run("openssl req -inform DER -in <tmp>/request.csr -noout -subject");
}

#[given(expr = "a certificate request altered after it was signed")]
async fn tampered_request(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let path = w.dir.join("request.csr");
    let mut csr = std::fs::read(&path).unwrap();
    let last = csr.len() - 1;
    csr[last] ^= 0x01;
    std::fs::write(&path, csr).unwrap();
    w.note(
        "One bit of the request's signature is flipped, as if the request were changed in transit.",
    );
}

#[given(expr = "a message {string}")]
async fn message(w: &mut Story, step: &cucumber::gherkin::Step, text: String) {
    w.begin(step);
    w.write("message", &text);
    w.run("openssl dgst -sha256 -binary -out <tmp>/message.sha256 <tmp>/message");
    expect_status(w, 0);
    w.run("openssl dgst -sha256 <tmp>/message");
    let digest = hex(&Sha256::digest(text.as_bytes()));
    w.token("digest", &digest);
    w.keep(digest);
}

#[given(expr = "OpenSSL's PKCS#11 provider is configured")]
async fn openssl_provider(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let provider = openssl_pkcs11_provider().expect(
        "OpenSSL's pkcs11-provider is not installed; the scenario is tagged @needs-openssl-provider",
    );
    assert!(
        artifact("debug/libtrusted_pkcs11.so").exists(),
        "build the module: cargo build -p trusted-pkcs11"
    );
    w.token("provider", provider.display().to_string());
    w.write(
        "openssl.cnf",
        "openssl_conf = openssl_init\n\n\
         [openssl_init]\nproviders = provider_sect\n\n\
         [provider_sect]\ndefault = default_sect\npkcs11 = pkcs11_sect\n\n\
         [default_sect]\nactivate = 1\n\n\
         [pkcs11_sect]\nmodule = <provider>\npkcs11-module-path = <module>\n\
         pkcs11-module-token-pin = 123456\nactivate = 1\n",
    );
}

#[given(expr = "an openssl ca configuration for the token")]
async fn openssl_ca_config(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    std::fs::create_dir_all(w.dir.join("ca/newcerts")).unwrap();
    std::fs::write(w.dir.join("ca/index.txt"), "").unwrap();
    std::fs::write(w.dir.join("ca/serial"), "1000\n").unwrap();
    w.write(
        "ca.cnf",
        "[ca]\ndefault_ca = CA_default\n\n\
         [CA_default]\ndir = <tmp>/ca\ndatabase = $dir/index.txt\n\
         new_certs_dir = $dir/newcerts\nserial = $dir/serial\n\
         certificate = <ca-root>\nprivate_key = pkcs11:id=%01;type=private\n\
         default_md = sha256\npolicy = policy_any\nx509_extensions = v3\n\
         copy_extensions = none\nunique_subject = no\n\n\
         [policy_any]\ncommonName = supplied\n\n\
         [v3]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature\n\
         subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n",
    );
}

#[given(expr = "the host has selected the applet and verified the PIN")]
async fn host_session(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let mut select = vec![0x00, INS_SELECT, 0x04, 0x00, PROFILE_AID.len() as u8];
    select.extend_from_slice(&PROFILE_AID);
    w.exchange(select).unwrap();
    verify_pin(w, SIM_PIN);
}

/// Send a payload with `INS_BEGIN` and `INS_CHUNK`, recording each exchange.
fn submit(w: &mut Story, app: u8, mech: u8, payload: &[u8]) {
    w.exchange(apdu(
        0x80,
        INS_BEGIN,
        app,
        mech,
        &(payload.len() as u32).to_be_bytes(),
    ))
    .unwrap();
    for chunk in payload.chunks(255) {
        w.exchange(apdu(0x80, INS_CHUNK, 0x00, 0x00, chunk))
            .unwrap();
    }
}

/// Read every page with `INS_REVIEW`, recording the exchanges, and show the
/// fields the device displays.
fn review(w: &mut Story) -> trusted_client::Review {
    let (page, sw) = w.card().unwrap().review(0).unwrap();
    w.last_card = Some(sw);
    let mut review = trusted_client::Review::parse(&page).unwrap();
    w.record(Evidence::Card(Apdu {
        command: apdu(0x80, INS_REVIEW, 0x00, 0x00, &[]),
        data: page,
        sw,
    }));
    for index in 1..review.pages {
        let (page, sw) = w.card().unwrap().review(index).unwrap();
        w.record(Evidence::Card(Apdu {
            command: apdu(0x80, INS_REVIEW, index, 0x00, &[]),
            data: page.clone(),
            sw,
        }));
        review.extend(index, &page).unwrap();
    }
    w.note(format!(
        "The fields the device shows on its display:\n\n```text\n{}\n```",
        review.text()
    ));
    w.review = Some(review.clone());
    review
}

// ------------------------------------------------------------------- when

#[when(expr = "I run {string}")]
async fn run(w: &mut Story, step: &cucumber::gherkin::Step, command: String) {
    w.begin(step);
    w.run(&command);
}

#[when(expr = "I approve on the device")]
async fn approve(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let reply = w.console("approve").unwrap();
    assert_eq!(reply["event"], "approved", "{reply}");
}

#[when(expr = "I reject on the device")]
async fn reject(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let reply = w.console("reject").unwrap();
    assert_eq!(reply["event"], "rejected", "{reply}");
}

fn verify_pin(w: &mut Story, pin: &str) {
    let mut data = pin.as_bytes().to_vec();
    data.resize(8, 0xFF);
    w.exchange(apdu(0x80, INS_VERIFY, 0x00, 0x00, &data))
        .unwrap();
}

#[when(expr = "the host tries the PIN {string}")]
async fn host_pin(w: &mut Story, step: &cucumber::gherkin::Step, pin: String) {
    w.begin(step);
    verify_pin(w, &pin);
}

#[given(expr = "the host submits the digest for review")]
async fn host_submits_digest(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let digest = unhex(&w.tokens["digest"]);
    submit(w, APP_RAW_DIGEST, MECH_ECDSA_PREHASHED, &digest);
    review(w);
}

#[given(expr = "the host submits the certificate request for review")]
async fn host_submits_certificate(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let request = std::fs::read(w.dir.join("request.csr")).unwrap();
    submit(w, APP_CA_ISSUANCE, MECH_ECDSA_SHA256, &request);
    review(w);
}

#[given(expr = "the host submits the Nostr event for review")]
async fn host_submits_nostr(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    // The event must name the device's own key: the host reads it off the
    // card, as it would from any token.
    let (data, sw) = w
        .exchange_data(apdu(0x80, INS_PUBKEY, 2, 0x00, &[]))
        .unwrap();
    assert_eq!(sw, SW_OK, "the card did not give its Nostr key");
    let pubkey = hex(&data[1..]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let event = json!({
        "pubkey": pubkey,
        "created_at": now,
        "kind": 1,
        "tags": [["t", "signer"]],
        "content": "Hello from the card protocol",
    });
    w.write("event.json", &serde_json::to_string_pretty(&event).unwrap());
    submit(
        w,
        APP_NOSTR_EVENT,
        MECH_SCHNORR_BIP340,
        &serde_json::to_vec(&event).unwrap(),
    );
    review(w);
}

fn keep_picture(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let name = w.screenshot().unwrap();
    w.note(format!("![The device's display](images/{name})"));
}

#[when(expr = "I keep a picture of the display")]
async fn picture_when(w: &mut Story, step: &cucumber::gherkin::Step) {
    keep_picture(w, step);
}

#[then(expr = "I keep a picture of the display")]
async fn picture_then(w: &mut Story, step: &cucumber::gherkin::Step) {
    keep_picture(w, step);
}

/// Turn the display to the next page of the review, the way a user does:
/// a local action. The host has no part in it.
fn turn_page(w: &mut Story) {
    let reply = w.console("page-next").unwrap();
    assert_eq!(
        reply["turned"],
        Value::Bool(true),
        "the display did not turn: {reply}"
    );
    w.check(format!(
        "The display turned to page {} of {}.",
        reply["page"], reply["pages"]
    ));
}

#[when(expr = "I turn the page on the device")]
async fn turn_page_when(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    turn_page(w);
}

#[then(expr = "I turn the page on the device")]
async fn turn_page_then(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    turn_page(w);
}

#[when(expr = "the host commits")]
async fn host_commits(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    w.exchange(apdu(0x80, INS_COMMIT, 0x00, 0x00, &[])).unwrap();
}

#[when(expr = "the host sends the instruction {string}")]
async fn host_instruction(w: &mut Story, step: &cucumber::gherkin::Step, instruction: String) {
    w.begin(step);
    let ins = u8::from_str_radix(instruction.trim_start_matches("0x"), 16).unwrap();
    w.exchange(apdu(0x80, ins, 0x00, 0x00, &[])).unwrap();
}

#[when(expr = "the host fetches the result")]
async fn host_fetches(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let result = w
        .card()
        .unwrap()
        .fetch_result()
        .unwrap()
        .expect("the device left no result");
    w.fetched = Some(result.len());
    w.result = Some(result);
    w.note("Read with `INS_RESULT_LEN` and `INS_RESULT_CHUNK`, as `trusted-client` does.");
}

/// Read a public key off the card with `INS_PUBKEY`. Whatever the device
/// answered is kept: the point on success, nothing on a refusal.
fn read_public_key(w: &mut Story, key: u8) {
    let (data, sw) = w
        .exchange_data(apdu(0x80, INS_PUBKEY, key, 0x00, &[]))
        .unwrap();
    if sw == SW_OK {
        let (algorithm, point) = data.split_first().expect("an algorithm code");
        w.public_key = Some((*algorithm, point.to_vec()));
        w.fetched = Some(point.len());
    } else {
        w.public_key = None;
        w.fetched = Some(0);
    }
}

#[when(expr = "the host reads public key {int}")]
async fn host_reads_key(w: &mut Story, step: &cucumber::gherkin::Step, key: u64) {
    w.begin(step);
    read_public_key(w, u8::try_from(key).expect("a key id is one byte"));
}

#[when(expr = "the host deauthenticates")]
async fn host_deauthenticates(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    w.exchange(apdu(0x80, INS_DEAUTH, 0x00, 0x00, &[])).unwrap();
}

#[when(expr = "{int} seconds pass without the host")]
async fn time_passes(w: &mut Story, step: &cucumber::gherkin::Step, seconds: u64) {
    w.begin(step);
    let reply = w.pass_time(seconds).unwrap();
    assert_eq!(reply["event"], "time", "{reply}");
    assert_eq!(reply["advanced_ms"], seconds * 1000, "{reply}");
    w.check(format!(
        "{seconds} s passed on the device's clock, with nothing sent to the card."
    ));
}

#[when(expr = "the host begins a digest request")]
async fn host_begins_digest(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    w.exchange(apdu(
        0x80,
        INS_BEGIN,
        APP_RAW_DIGEST,
        MECH_ECDSA_PREHASHED,
        &32u32.to_be_bytes(),
    ))
    .unwrap();
}

// ------------------------------------------------------------------- then

#[then(expr = "it succeeds")]
async fn succeeds(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    expect_status(w, 0);
    w.check("exit status 0");
}

#[then(expr = "it fails")]
async fn fails(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let status = w.last().exit.expect("the program is installed");
    assert_ne!(status, 0, "the command unexpectedly succeeded");
    w.check(format!("exit status {status}"));
}

#[then(expr = "stdout contains {string}")]
async fn stdout_contains(w: &mut Story, step: &cucumber::gherkin::Step, expected: String) {
    w.begin(step);
    assert!(
        holds(&expected, &w.last().stdout),
        "stdout does not contain {expected:?}:\n{}",
        w.last().stdout
    );
    w.check(format!("stdout contains `{expected}`"));
}

#[then(expr = "stderr contains {string}")]
async fn stderr_contains(w: &mut Story, step: &cucumber::gherkin::Step, expected: String) {
    w.begin(step);
    assert!(
        holds(&expected, &w.last().stderr),
        "stderr does not contain {expected:?}:\n{}",
        w.last().stderr
    );
    w.check(format!("stderr contains `{expected}`"));
}

#[then(expr = "the JSON has:")]
async fn json_has(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let json = w.json();
    for (path, expected) in rows(step) {
        let actual = text(at(&json, path).unwrap_or_else(|| panic!("{path} is missing")));
        assert!(
            satisfies(expected, &actual),
            "{path}: {actual:?} does not match {expected:?}"
        );
        w.check(if expected.starts_with('/') {
            format!("{path} matches {expected}")
        } else {
            format!("{path} is {actual}")
        });
    }
}

#[then(expr = "the JSON field {string} is written to {string}")]
async fn json_field_to_file(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    path: String,
    file: String,
) {
    w.begin(step);
    let value = text(at(&w.json(), &path).unwrap_or_else(|| panic!("{path} is missing")));
    let target = w.expand(&file);
    let bytes = if value.len().is_multiple_of(2) && value.chars().all(|c| c.is_ascii_hexdigit()) {
        unhex(&value)
    } else {
        value.into_bytes()
    };
    std::fs::write(&target, bytes).unwrap();
    w.check(format!("{path} is saved to {file}"));
}

#[then(expr = "the JSON lists {int} keys")]
async fn json_lists_keys(w: &mut Story, step: &cucumber::gherkin::Step, expected: usize) {
    w.begin(step);
    let json = w.json();
    let keys = json["keys"].as_array().expect("a list of keys");
    assert_eq!(keys.len(), expected, "{keys:?}");
    w.check(format!("The device holds {expected} keys."));
}

#[then(expr = "the display shows the review:")]
async fn display_shows_review(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let review = w.review.clone().expect("the device shows a review");
    for (name, expected) in rows(step) {
        let actual = review
            .value(name)
            .unwrap_or_else(|| panic!("no {name:?} in {review:?}"));
        assert!(
            satisfies(expected, actual),
            "{name}: {actual:?} does not match {expected:?}"
        );
        w.check(format!("the display shows {name}: {actual}"));
    }
}

#[then(expr = "the device showed the review:")]
async fn review_shows(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let json = w.json();
    let fields = json["review"]
        .as_array()
        .expect("the command reported the device's review");
    for (name, expected) in rows(step) {
        let field = fields
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("the review has no {name:?}: {fields:?}"));
        let actual = text(&field["value"]);
        assert!(
            satisfies(expected, &actual),
            "{name}: {actual:?} does not match {expected:?}"
        );
        w.check(if expected.starts_with('/') {
            format!("the device showed {name} matching {expected}")
        } else {
            format!("the device showed {name}: {actual}")
        });
    }
}

#[then(expr = "the event id is the SHA-256 of the serialized event")]
async fn event_id(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let event = w.json()["event"].clone();
    let serialized = serde_json::to_vec(&json!([
        0,
        event["pubkey"],
        event["created_at"],
        event["kind"],
        event["tags"],
        event["content"],
    ]))
    .unwrap();
    let recomputed = hex(&Sha256::digest(serialized));
    assert_eq!(
        event["id"], recomputed,
        "the event id is not the digest of the event"
    );
    w.check("The id equals SHA-256 of `[0, pubkey, created_at, kind, tags, content]`");
}

#[then(expr = "the BIP340 signature verifies with libsecp256k1")]
async fn bip340(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let event = w.json()["event"].clone();
    let key: [u8; 32] = unhex(&text(&event["pubkey"])).try_into().unwrap();
    let message: [u8; 32] = unhex(&text(&event["id"])).try_into().unwrap();
    let signature: [u8; 64] = unhex(&text(&event["sig"])).try_into().unwrap();
    secp256k1::schnorr::verify(
        &secp256k1::schnorr::Signature::from_byte_array(signature),
        &message,
        &secp256k1::XOnlyPublicKey::from_byte_array(key).unwrap(),
    )
    .expect("the BIP340 signature does not verify");
    w.check("libsecp256k1 verifies the 64-byte BIP340 signature over the id");
}

#[then(expr = "the npub and note encode the pubkey and id")]
async fn bech32_roundtrip(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let json = w.json();
    let (hrp, pubkey) = bech32::decode(json["npub"].as_str().unwrap()).unwrap();
    assert_eq!(hrp.as_str(), "npub");
    assert_eq!(hex(&pubkey), json["event"]["pubkey"].as_str().unwrap());
    let (hrp, id) = bech32::decode(json["note"].as_str().unwrap()).unwrap();
    assert_eq!(hrp.as_str(), "note");
    assert_eq!(hex(&id), json["event"]["id"].as_str().unwrap());
    w.check("`npub` is the pubkey in bech32, and `note` is the id");
}

#[then(expr = "nak, when installed, verifies the event")]
async fn nak(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    if installed("nak").is_none() {
        w.note("`nak` is not installed here, so this third-party check was skipped.");
        return;
    }
    let event = serde_json::to_string_pretty(&w.json()["event"]).unwrap();
    w.write("event.signed.json", &event);
    w.run("nak verify < <tmp>/event.signed.json");
    expect_status(w, 0);
    w.check("`nak verify` accepts the event");
}

/// Turn a raw `r || s` file into the DER `ECDSA-Sig-Value` X.509 uses, with
/// OpenSSL's own ASN.1 template, and let OpenSSL verify it.
fn openssl_verifies_raw(w: &mut Story, key: &str, message: &str) {
    let raw = std::fs::read(w.dir.join("signature.raw")).unwrap();
    assert_eq!(raw.len(), 64, "a P-256 signature is 64 bytes of r || s");
    w.write(
        "signature.asn1",
        &format!(
            "asn1=SEQUENCE:ecdsa_sig\n\n[ecdsa_sig]\n\
             r=INTEGER:0x{}\ns=INTEGER:0x{}\n",
            hex(&raw[..32]),
            hex(&raw[32..])
        ),
    );
    w.run("openssl asn1parse -genconf <tmp>/signature.asn1 -out <tmp>/signature.der");
    expect_status(w, 0);
    w.run(&format!(
        "openssl dgst -sha256 -verify <tmp>/{key} -signature <tmp>/signature.der <tmp>/{message}"
    ));
    expect_status(w, 0);
    let with = if key == "card-pub.pem" {
        "the public key the card gave"
    } else {
        "the CA public key"
    };
    w.check(format!(
        "OpenSSL verifies the signature over the message with {with}"
    ));
}

#[then(expr = "the digest signature verifies with OpenSSL")]
async fn digest_signature_openssl(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let json = w.json();
    std::fs::write(
        w.dir.join("ca-pub.der"),
        subject_public_key_info(&unhex(json["ca_pubkey"].as_str().unwrap())),
    )
    .unwrap();
    std::fs::write(
        w.dir.join("signature.raw"),
        unhex(json["signature"].as_str().unwrap()),
    )
    .unwrap();
    w.run("openssl pkey -pubin -inform DER -in <tmp>/ca-pub.der -out <tmp>/ca-pub.pem");
    expect_status(w, 0);
    openssl_verifies_raw(w, "ca-pub.pem", "message");
}

#[then(expr = "the exported signature {string} verifies with OpenSSL")]
async fn exported_signature_openssl(w: &mut Story, step: &cucumber::gherkin::Step, file: String) {
    w.begin(step);
    std::fs::copy(w.expand(&file), w.dir.join("signature.raw")).unwrap();
    openssl_verifies_raw(w, "ca-pub.pem", "message");
}

#[then(expr = "OpenSSL verifies the certificate {string} against the CA root")]
async fn openssl_verifies_certificate(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    certificate: String,
) {
    w.begin(step);
    assert_ne!(
        w.tokens["ca-root"], "<none>",
        "no CA root certificate is known"
    );
    w.run(&format!("openssl verify -CAfile <ca-root> {certificate}"));
    expect_status(w, 0);
}

#[then(expr = "the certificate {string} says:")]
async fn certificate_says(w: &mut Story, step: &cucumber::gherkin::Step, certificate: String) {
    w.begin(step);
    w.run(&format!(
        "openssl x509 -in {certificate} -noout -subject -issuer -dates \
         -ext keyUsage,subjectAltName,basicConstraints"
    ));
    expect_status(w, 0);
    let said = crate::transcript::openssl_names(&w.last().stdout);
    for expected in rows(step).map(|(expected, _)| expected) {
        assert!(
            said.contains(expected.trim()),
            "the certificate does not say {expected:?}:\n{said}"
        );
        w.check(format!("the certificate says `{expected}`"));
    }
}

#[then(expr = "the device audit log shows {int} approved signing operation(s)")]
async fn audit_sign(w: &mut Story, step: &cucumber::gherkin::Step, expected: usize) {
    w.begin(step);
    let audit = w.audit().unwrap();
    assert_eq!(
        audit.sign,
        expected,
        "the audit log holds {}",
        audit.describe()
    );
    assert_eq!(
        audit.approved, expected,
        "every signature needs exactly one approval"
    );
    w.check(format!("The audit log holds {}.", audit.describe()));
}

/// Ask the device's console, which is not the card, how things stand.
fn device_state(w: &mut Story) -> Value {
    let reply = w.console("status").unwrap();
    assert_eq!(reply["event"], "state", "{reply}");
    reply["data"].clone()
}

#[then(expr = "the device says its login is over")]
async fn login_over(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let state = device_state(w);
    assert_eq!(
        state["pin"],
        Value::Bool(false),
        "the PIN is still verified: {state}"
    );
    assert_eq!(state["screen"], "failed", "{state}");
    w.check(String::from(
        "The device says its login is over: the PIN is not verified, and the display shows `failed`.",
    ));
}

#[then(expr = "the device says its login holds")]
async fn login_holds(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let state = device_state(w);
    assert_eq!(
        state["pin"],
        Value::Bool(true),
        "the PIN is not verified: {state}"
    );
    w.check("The device says its login holds: the PIN is still verified.");
}

/// Check a count of the audit log's, and say the count in the walkthrough:
/// the step names what it counts, so the check does too.
fn audit_count(w: &mut Story, what: &str, found: usize, expected: usize) {
    let audit = w.audit().unwrap();
    assert_eq!(found, expected, "the audit log holds {}", audit.describe());
    w.check(format!(
        "The audit log holds {expected} {what}{}.",
        if expected == 1 { "" } else { "s" }
    ));
}

#[then(expr = "the audit log holds {int} idle timeout(s)")]
async fn audit_idle(w: &mut Story, step: &cucumber::gherkin::Step, expected: usize) {
    w.begin(step);
    let audit = w.audit().unwrap();
    audit_count(w, "idle timeout", audit.idle, expected);
}

#[then(expr = "the audit log holds {int} session timeout(s)")]
async fn audit_timed_out(w: &mut Story, step: &cucumber::gherkin::Step, expected: usize) {
    w.begin(step);
    let audit = w.audit().unwrap();
    audit_count(w, "session timeout", audit.timed_out, expected);
}

#[then(expr = "nothing was signed")]
async fn nothing_signed(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let audit = w.audit().unwrap();
    assert_eq!(audit.sign, 0, "the audit log holds {}", audit.describe());
    let other = audit.describe();
    let other = if other == "no records" {
        String::new()
    } else {
        format!(" It also holds {other}.")
    };
    w.check(format!("The audit log shows no signing operation.{other}"));
}

#[then(expr = "the audit log holds {int} wrong PIN attempt(s) and {int} lockout(s)")]
async fn audit_wrong_pin(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    wrong: usize,
    locked: usize,
) {
    w.begin(step);
    let audit = w.audit().unwrap();
    assert_eq!(
        (audit.wrong_pin, audit.locked),
        (wrong, locked),
        "the audit log holds {}",
        audit.describe()
    );
    w.check(format!("The audit log holds {}.", audit.describe()));
}

#[then(expr = "the device refused with status word {string}")]
async fn device_refused(w: &mut Story, step: &cucumber::gherkin::Step, status_word: String) {
    w.begin(step);
    let needle = format!("SW {status_word}");
    assert!(
        w.last().stderr.contains(&needle),
        "stderr does not report {needle}:\n{}",
        w.last().stderr
    );
    let audit = w.audit().unwrap();
    assert!(
        audit.refused > 0,
        "the audit log records no refusal: {}",
        audit.describe()
    );
    w.check(format!(
        "The device answered {status_word}; the audit log holds {}.",
        audit.describe()
    ));
}

#[then(expr = "the card answers {string}")]
async fn card_answers(w: &mut Story, step: &cucumber::gherkin::Step, status_word: String) {
    w.begin(step);
    let expected = u16::from_str_radix(status_word.trim_start_matches("0x"), 16).unwrap();
    assert_eq!(
        w.last_card,
        Some(expected),
        "the card did not answer {status_word}"
    );
    w.check(format!("The card answered SW {status_word}."));
}

#[then(expr = "the host received {int} bytes")]
async fn received(w: &mut Story, step: &cucumber::gherkin::Step, expected: usize) {
    w.begin(step);
    assert_eq!(w.fetched, Some(expected), "the result has another length");
    w.check(format!("The host received {expected} bytes."));
}

/// The public key the host read last, as algorithm code and point.
fn read_key(w: &mut Story) -> (u8, Vec<u8>) {
    w.public_key
        .clone()
        .expect("the host has read no public key")
}

#[then(expr = "it is the CA key's P-256 point")]
async fn it_is_the_ca_point(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let (algorithm, point) = read_key(w);
    assert_eq!(algorithm, 1, "the algorithm code is not P-256");
    assert_eq!(point.len(), 65, "the point is not 65 bytes");
    assert_eq!(point[0], 0x04, "the point is not uncompressed");
    // The root certificate that the CA key issued says the same.
    let fixtures = &w
        .sim
        .as_ref()
        .expect("the simulator is running")
        .fixtures_dir;
    std::fs::copy(fixtures.join("ca_root.der"), w.dir.join("ca-root.der")).unwrap();
    w.run(
        "openssl x509 -inform DER -in <tmp>/ca-root.der -pubkey -noout -out <tmp>/ca-root-pub.pem",
    );
    expect_status(w, 0);
    w.run("openssl pkey -pubin -in <tmp>/ca-root-pub.pem -outform DER -out <tmp>/ca-root-pub.der");
    expect_status(w, 0);
    let spki = std::fs::read(w.dir.join("ca-root-pub.der")).unwrap();
    assert_eq!(
        spki.get(spki.len() - 65..),
        Some(point.as_slice()),
        "the point is not the public key of the root certificate"
    );
    w.check(format!(
        "Algorithm `01`, and the point is the public key of the root certificate: `{}`.",
        hex(&point)
    ));
}

#[then(expr = "it is the Nostr key's x-only coordinate")]
async fn it_is_the_nostr_key(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let (algorithm, point) = read_key(w);
    assert_eq!(algorithm, 2, "the algorithm code is not secp256k1");
    assert_eq!(point.len(), 32, "the coordinate is not 32 bytes");
    // The device's console, the other way to ask it, says the same.
    let shown = w.console("nostr-pubkey").unwrap()["pubkey"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(hex(&point), shown, "the card and the console disagree");
    w.check(format!(
        "Algorithm `02`, and the coordinate is the Nostr key the device names: `{shown}`."
    ));
}

#[then(expr = "the signature the host fetched verifies with the key the card gave")]
async fn signature_verifies_with_read_key(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let (_, point) = read_key(w);
    std::fs::write(w.dir.join("card-pub.der"), subject_public_key_info(&point)).unwrap();
    w.run("openssl pkey -pubin -inform DER -in <tmp>/card-pub.der -out <tmp>/card-pub.pem");
    expect_status(w, 0);
    let result = w.result.clone().expect("the host has fetched no result");
    std::fs::write(w.dir.join("signature.raw"), result).unwrap();
    openssl_verifies_raw(w, "card-pub.pem", "message");
}

#[then(expr = "the token offers the objects:")]
async fn token_objects(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let mut labels: Vec<String> = w
        .last()
        .stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("label:").map(str::trim))
        .map(String::from)
        .collect();
    let mut expected: Vec<String> = column(step).map(String::from).collect();
    labels.sort();
    expected.sort();
    assert_eq!(labels, expected, "the token lists {labels:?}");
    w.check(format!("The token offers {}.", labels.join(", ")));
}

#[then(expr = "the file {string} is {int} bytes")]
async fn file_size(w: &mut Story, step: &cucumber::gherkin::Step, file: String, size: usize) {
    w.begin(step);
    let path = w.expand(&file);
    let real = std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path))
        .len();
    assert_eq!(real, size as u64, "{file} is {real} bytes");
    w.check(format!("{file} is {size} bytes."));
}

#[then(expr = "the file {string} is the simulator's CA certificate")]
async fn file_is_ca(w: &mut Story, step: &cucumber::gherkin::Step, file: String) {
    w.begin(step);
    let sim = w.sim.as_ref().expect("a simulator is running");
    let exported = std::fs::read(w.expand(&file)).unwrap();
    assert_eq!(
        exported,
        std::fs::read(sim.fixtures_dir.join("ca_root.der")).unwrap()
    );
    w.check(format!(
        "{file} is byte for byte the certificate of the simulator's CA."
    ));
}

#[then(expr = "the audit log {string} shows {int} signing operation(s)")]
async fn evidence_audit(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    audit_log: String,
    expected: usize,
) {
    w.begin(step);
    let audit = Audit::read(std::path::Path::new(&w.expand(&audit_log))).unwrap();
    assert_eq!(audit.sign, expected, "{}", audit.describe());
    w.check(format!("`{audit_log}` holds {}.", audit.describe()));
}

// --------------------------------------------------------- the audit chain

/// The first record of a log: how the device says it made its key.
#[then(
    expr = "the first record of {string} says key {int} was made from {string} after {int} resets, the continuous test passed"
)]
async fn first_record_says_how_the_key_was_made(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    log: String,
    key_id: u8,
    source: String,
    resets: u32,
) {
    w.begin(step);
    let path = w.expand(&log);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {log}: {e}"));
    let first: serde_json::Value = serde_json::from_str(text.lines().next().expect("a record"))
        .unwrap_or_else(|e| panic!("{log}: line 1 is not one JSON record: {e}"));
    let expected = serde_json::json!({
        "seq": 1,
        "op": "keygen",
        "key_id": key_id,
        "decision": "made",
        "rng_source": source,
        "rng_resets": resets,
        "rng_test": "passed",
        "content_fp": null,
        "prev_tag": "0".repeat(64),
    });
    for (field, value) in expected.as_object().unwrap() {
        assert_eq!(&first[field], value, "{log}: record 1, {field}");
    }
    w.check(format!(
        "The first record of `{log}`: key {key_id} was made from `{source}`, after {resets} \
         reset{plural} of that generator, the continuous test passed; it says zero before it, \
         and nothing of the key is in it.",
        plural = if resets == 1 { "" } else { "s" }
    ));
}

/// The head tag the last command printed: `signer-cli audit verify` and
/// `signer-cli audit export` end with it, and with `--json` it is the
/// `head_tag` field.
fn head_tag(w: &Story) -> String {
    let stdout = &w.last().stdout;
    if stdout.trim_start().starts_with('{') {
        w.json()["head_tag"]
            .as_str()
            .expect("head_tag in the JSON")
            .to_string()
    } else {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("head tag: "))
            .expect("the command printed a head tag")
            .to_string()
    }
}

#[then(expr = "I note the head tag")]
async fn note_head_tag(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let head = head_tag(w);
    assert_eq!(head.len(), 64, "a tag is thirty-two bytes in hexadecimal");
    w.check(format!(
        "The head tag is noted, to hold this log to later: `{head}`. A command after names it as `<head>`."
    ));
    w.head = Some(head.clone());
    w.token("head", head);
}

#[then(expr = "the head tag is the one noted")]
async fn head_tag_is_the_one_noted(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let head = head_tag(w);
    assert_eq!(
        Some(&head),
        w.head.as_ref(),
        "the head tag is not the one noted"
    );
    w.check("The head tag is the one noted: the same lines hash to the same tag.");
}

#[then(expr = "the JSON field {string} is the head tag noted")]
async fn json_field_is_the_head_tag_noted(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    path: String,
) {
    w.begin(step);
    let value = text(at(&w.json(), &path).unwrap_or_else(|| panic!("{path} is missing")));
    assert_eq!(
        Some(value.as_str()),
        w.head.as_deref(),
        "{path} is not the head tag noted"
    );
    w.check(format!("{path} is the head tag noted."));
}

#[then(expr = "the file {string} holds the head tag noted")]
async fn file_holds_the_head_tag(w: &mut Story, step: &cucumber::gherkin::Step, file: String) {
    w.begin(step);
    let path = w.expand(&file);
    let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {file}: {e}"));
    let held = content.trim();
    assert_eq!(
        Some(held),
        w.head.as_deref(),
        "{file} does not hold the head tag noted"
    );
    // The tag and a line break: as `--expect-head "$(cat FILE)"` takes it.
    assert_eq!(
        content,
        format!("{held}\n"),
        "{file} is not one tag and a line break"
    );
    w.check(format!(
        "{file} holds the head tag noted, and a line break."
    ));
}

#[then(expr = "the file {string} is the log {string}, byte for byte")]
async fn file_is_the_log(w: &mut Story, step: &cucumber::gherkin::Step, file: String, log: String) {
    w.begin(step);
    let (file_path, log_path) = (w.expand(&file), w.expand(&log));
    let (file_bytes, log_bytes) = (
        std::fs::read(&file_path).unwrap_or_else(|e| panic!("read {file}: {e}")),
        std::fs::read(&log_path).unwrap_or_else(|e| panic!("read {log}: {e}")),
    );
    assert_eq!(file_bytes, log_bytes, "{file} is not {log}, byte for byte");
    w.check(format!(
        "{file} is {log}, byte for byte: {} bytes.",
        file_bytes.len()
    ));
}

#[then(expr = "the file {string} does not exist")]
async fn file_does_not_exist(w: &mut Story, step: &cucumber::gherkin::Step, file: String) {
    w.begin(step);
    let expanded = w.expand(&file);
    let path = Path::new(&expanded);
    assert!(!path.exists(), "{} exists", path.display());
    w.check(format!("{file} does not exist."));
}

#[then(expr = "the head tag is another one")]
async fn head_tag_is_another(w: &mut Story, step: &cucumber::gherkin::Step) {
    w.begin(step);
    let head = head_tag(w);
    assert_ne!(Some(&head), w.head.as_ref(), "the head tag did not change");
    w.check(
        "The head tag is another one. The chain did not see the change; \
         the tag noted when the log was whole does.",
    );
}

/// Read a log, change its lines, and write it back as a log: one record
/// per line, everything not changed byte for byte as it was; with no
/// record left, no bytes. Returns how many records it holds afterwards.
fn edit_log(w: &Story, log: &str, edit: impl FnOnce(&mut Vec<String>)) -> usize {
    let path = w.expand(log);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {log}: {e}"));
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    edit(&mut lines);
    let mut out = lines.join("\n");
    if !lines.is_empty() {
        out.push('\n');
    }
    std::fs::write(&path, out).unwrap_or_else(|e| panic!("write {log}: {e}"));
    lines.len()
}

/// The decision a record's line says, as the text between the quotes.
fn decision_of(line: &str) -> String {
    line.split("\"decision\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the record has a decision")
        .to_string()
}

#[when(expr = "I change the decision of record {int} in {string} to {string}")]
async fn change_decision(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    record: usize,
    log: String,
    decision: String,
) {
    w.begin(step);
    let mut said = String::new();
    let count = edit_log(w, &log, |lines| {
        let line = &mut lines[record - 1];
        said = decision_of(line);
        *line = line.replace(
            &format!("\"decision\":\"{said}\""),
            &format!("\"decision\":\"{decision}\""),
        );
    });
    w.note(format!(
        "`{log}` is changed: record {record} said `{said}`; it is made to say `{decision}`. \
         The log holds {count} records."
    ));
}

#[when(expr = "I remove record {int} from {string}")]
async fn remove_record(w: &mut Story, step: &cucumber::gherkin::Step, record: usize, log: String) {
    w.begin(step);
    let count = edit_log(w, &log, |lines| {
        lines.remove(record - 1);
    });
    w.note(format!(
        "`{log}` is changed: record {record} is taken out. The log holds {count} records."
    ));
}

#[when(expr = "I reverse the records of {string}")]
async fn reverse_records(w: &mut Story, step: &cucumber::gherkin::Step, log: String) {
    w.begin(step);
    let count = edit_log(w, &log, |lines| lines.reverse());
    w.note(format!(
        "`{log}` is changed: the records are reversed, the last first. The log holds {count} records."
    ));
}

#[when(expr = "I replace record {int} in {string} with the line {string}")]
async fn replace_record(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    record: usize,
    log: String,
    text: String,
) {
    w.begin(step);
    let count = edit_log(w, &log, |lines| lines[record - 1] = text.clone());
    w.note(format!(
        "`{log}` is changed: record {record} is replaced by the line `{text}`. \
         The log holds {count} records."
    ));
}

#[when(expr = "I cut the last record off {string}")]
async fn cut_last(w: &mut Story, step: &cucumber::gherkin::Step, log: String) {
    w.begin(step);
    let count = edit_log(w, &log, |lines| {
        lines.pop();
    });
    w.note(format!(
        "`{log}` is changed: the last record is cut off. The log holds {count} records."
    ));
}

#[when(expr = "I cut the first record off {string}")]
async fn cut_first(w: &mut Story, step: &cucumber::gherkin::Step, log: String) {
    w.begin(step);
    let count = edit_log(w, &log, |lines| {
        lines.remove(0);
    });
    w.note(format!(
        "`{log}` is changed: the first record is cut off. The log holds {count} records."
    ));
}

#[when(expr = "I empty the log {string}")]
async fn empty_log(w: &mut Story, step: &cucumber::gherkin::Step, log: String) {
    w.begin(step);
    let count = edit_log(w, &log, |lines| {
        lines.clear();
    });
    w.note(format!(
        "`{log}` is changed: every record is taken out. The log holds {count} records."
    ));
}

/// The hand that changed a log writes its head tag beside it too: what
/// `audit verify` now prints, into the file an export wrote. The tag is
/// named `<beside>` to the commands after.
#[when(expr = "I write the head tag of the log {string} to {string}")]
async fn write_head_beside(
    w: &mut Story,
    step: &cucumber::gherkin::Step,
    log: String,
    head_file: String,
) {
    w.begin(step);
    w.run(&format!("signer-cli audit verify {log}"));
    expect_status(w, 0);
    let head = head_tag(w);
    let path = w.expand(&head_file);
    std::fs::write(&path, format!("{head}\n")).unwrap_or_else(|e| panic!("write {head_file}: {e}"));
    w.token("beside", head.clone());
    w.note(format!(
        "`{head_file}` is rewritten with the head tag `{log}` verifies to now, \
         as an export would have written it."
    ));
}

#[when(expr = "I copy the log {string} to {string}")]
async fn copy_log(w: &mut Story, step: &cucumber::gherkin::Step, from: String, to: String) {
    w.begin(step);
    let (from_path, to_path) = (w.expand(&from), w.expand(&to));
    std::fs::copy(&from_path, &to_path).unwrap_or_else(|e| panic!("copy {from}: {e}"));
    assert_eq!(
        std::fs::read(&from_path).unwrap(),
        std::fs::read(&to_path).unwrap(),
        "the copy is not the log"
    );
    w.note(format!(
        "`{to}` is a copy of `{from}`, to change while the original stays as the device wrote it."
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use cucumber::gherkin::{Feature, GherkinEnv};

    /// A step with a table, as the parser hands it to the step functions.
    fn table_step(table: &str) -> cucumber::gherkin::Step {
        let text = format!("Feature: t\n  Scenario: s\n    Then a step:\n{table}");
        let feature = Feature::parse(&text, GherkinEnv::default()).unwrap();
        feature.scenarios[0].steps[0].clone()
    }

    #[test]
    fn every_row_of_a_table_is_checked_including_the_first() {
        let step = table_step("      | Operation | Sign a 32-byte digest |\n      | Coverage  | DIGEST ONLY         |\n");
        assert_eq!(
            rows(&step).collect::<Vec<_>>(),
            [
                ("Operation", "Sign a 32-byte digest"),
                ("Coverage", "DIGEST ONLY")
            ]
        );
        // A table of one row is checked: it is not a header.
        let step = table_step("      | verified | true |\n");
        assert_eq!(rows(&step).collect::<Vec<_>>(), [("verified", "true")]);
    }
}
