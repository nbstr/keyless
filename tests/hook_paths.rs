//! The Rust port of `secretpaths`, `targets`, `scriptpaths` and `served`
//! against the Python modules it replaces, answer for answer.
//!
//! Three sources of calls, each compared on the whole answer — every path,
//! every origin, every sentence, or the fact that Python raised:
//!
//! - **recorded**: the Python engine runs every case of the parity corpora
//!   with each function of the four modules wrapped (`tests/hook_paths/
//!   pyside.py`), and every call it makes, nested calls included, is replayed
//!   through the port in the same directory tree, under the same `HOME` and
//!   working directory;
//! - **generated**: a fixed-seed walk over the shapes these functions have to
//!   tell apart, against a fixture tree with a symlink, a loop, a dangling
//!   link and a name that is not ASCII, and over file bodies for `names_in`;
//! - **the daemon**: `ask_daemon` and `served` against a stand-in `keylessd`
//!   answering each frame shape a real one can send.
//!
//! A run prints how many calls of each function it compared, so a corpus that
//! stopped reaching a function shows as a count that fell, never as a pass.
//! The fuzz half proves the port never panics on arbitrary strings.

mod hook_parity_support;
mod hook_paths_support;

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

use hook_parity_support::corpus::{self, corpus_dir};
use hook_paths_support::Tally;
use hook_paths_support::generate::{self, Rng, Tree};
use hook_paths_support::python::{answers, request};
use hook_paths_support::recorded::replay_corpus;
use hook_paths_support::replay::answer;
use keyless::hook::pyos::Host;
use keyless::hook::{scriptpaths, secretpaths, served, targets};
use serde_json::{Value, json};

/// Floors under the measured counts: a corpus that stopped reaching a function
/// fails by name.
const RECORDED_FLOORS: &[(&str, usize)] = &[
    ("paths.resolve", 2300),
    ("secretpaths.expansions_spanned", 45_000),
    ("secretpaths.expansions", 28_000),
    ("secretpaths.is_allowed", 16_000),
    ("secretpaths.is_protected", 16_000),
    ("secretpaths.resolve", 20_000),
    ("secretpaths.names_in", 280),
    ("secretpaths.match_sentence", 400),
    ("targets.reader_class", 420),
    ("targets.rewritable", 320),
    ("scriptpaths.resolve", 600),
    ("scriptpaths.regular", 250),
    ("scriptpaths.size", 80),
    ("scriptpaths.read", 70),
    ("scriptpaths.executable", 40),
    ("scriptpaths.home", 35),
    ("served.served", 260),
    ("served.classify", 600),
    ("served.advice_lines", 260),
];

#[test]
fn every_call_the_corpora_make_is_answered_alike() {
    let corpus = corpus::load(&corpus_dir());
    let (tally, cases) = replay_corpus(&corpus);
    let report = tally.report();
    println!("recorded calls over {cases} cases:\n{report}");
    assert_eq!(
        tally.unrepresentable, 0,
        "a recorded call could not be written"
    );
    assert!(tally.disagreements.is_empty(), "{report}");
    for (function, floor) in RECORDED_FLOORS {
        let got = tally.per_function.get(*function).copied().unwrap_or(0);
        assert!(
            got >= *floor,
            "{function}: {got} recorded calls, under {floor}\n{report}"
        );
    }
}

fn compare_generated(tally: &mut Tally, calls: &[(String, Value, Host)]) {
    let requests: Vec<Value> = calls
        .iter()
        .map(|(f, args, host)| request(f, args, host))
        .collect();
    let python = answers(&requests);
    for ((function, args, host), python) in calls.iter().zip(python) {
        let args_list = args.as_array().cloned().unwrap_or_default();
        let rust = answer(function, &args_list, host);
        tally.compare("generated", function, args, &python, rust);
    }
}

#[test]
fn generated_calls_are_answered_alike() {
    let tree = Tree::build("generated");
    let mut tally = Tally::default();
    compare_generated(&mut tally, &generate::calls(&tree, 6000, 0x5eed_0001));

    let bodies = tree.root.join("bodies");
    std::fs::create_dir_all(&bodies).expect("mkdir bodies");
    let host = tree.hosts().remove(0);
    let files: Vec<(String, Value, Host)> = generate::name_files(&bodies, 600, 0x5eed_0002)
        .into_iter()
        .map(|path| {
            (
                "secretpaths.names_in".to_owned(),
                json!([path]),
                host.clone(),
            )
        })
        .collect();
    compare_generated(&mut tally, &files);

    let report = tally.report();
    println!("generated calls:\n{report}");
    assert!(tally.disagreements.is_empty(), "{report}");
    assert!(tally.total() >= 6600, "{report}");
    let protected = tally
        .per_function
        .get("secretpaths.is_protected")
        .copied()
        .unwrap_or(0);
    assert!(protected >= 800, "{report}");
}

/// A stand-in `keylessd` that answers one connection with `reply`, or holds
/// it open in silence when `reply` is `None`.
fn stand_in(
    socket: &std::path::Path,
    reply: Option<&'static [u8]>,
) -> std::thread::JoinHandle<String> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).expect("bind the stand-in");
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let mut stream = stream;
        match reply {
            Some(bytes) => {
                let _ = stream.write_all(bytes);
            }
            None => std::thread::sleep(Duration::from_millis(700)),
        }
        line
    })
}

/// The `op` of the request line a stand-in received.
fn op(line: &str) -> String {
    serde_json::from_str::<Value>(line).map_or_else(
        |_| String::new(),
        |v| v["op"].as_str().unwrap_or_default().to_owned(),
    )
}

/// Every frame shape a real `keylessd` sends to `Op::Names`, and the ways it
/// can fail to send one.
const DAEMON_REPLIES: &[(&str, Option<&[u8]>)] = &[
    (
        "names",
        Some(b"{\"v\":1,\"status\":\"info\",\"names\":[\"B_TOKEN\",\"A_KEY\"]}\n"),
    ),
    // `Reply::encode` skips an empty list, so a daemon serving nothing sends
    // no `names` field at all.
    ("no names", Some(b"{\"v\":1,\"status\":\"info\"}\n")),
    (
        "failed",
        Some(b"{\"v\":1,\"status\":\"failed\",\"reason\":\"store\"}\n"),
    ),
    (
        "denied",
        Some(b"{\"v\":1,\"status\":\"denied\",\"reason\":\"attestation\"}\n"),
    ),
    ("not json", Some(b"nonsense\n")),
    ("closed", Some(b"")),
    ("silent", None),
];

#[test]
fn the_daemon_lookup_is_answered_alike_on_every_reply() {
    let dir = std::path::PathBuf::from(format!("/tmp/kl-served-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let socket = dir.join("d.sock");
    let host = Host {
        home_var: Some(dir.to_string_lossy().into_owned()),
        cwd: Some(dir.to_string_lossy().into_owned()),
    };
    for (what, reply) in DAEMON_REPLIES {
        let server = stand_in(&socket, *reply);
        let python = answers(&[request(
            "served.ask_daemon",
            &json!([socket.to_string_lossy()]),
            &host,
        )])
        .remove(0);
        let asked = server.join().expect("the stand-in ran");
        assert_eq!(op(&asked), "names", "{what}: Python asked {asked}");

        let server = stand_in(&socket, *reply);
        let started = Instant::now();
        let rust = answer(
            "served.ask_daemon",
            &[json!(socket.to_string_lossy())],
            &host,
        )
        .expect("ported");
        let took = started.elapsed();
        let asked = server.join().expect("the stand-in ran");
        assert_eq!(op(&asked), "names", "{what}: Rust asked {asked}");
        assert_eq!(python, rust, "{what}");
        assert!(
            took < Duration::from_millis(600),
            "{what}: the lookup took {took:?}"
        );
    }

    // `served` end to end: a config that turns the daemon on and names this
    // socket, so declared and minted names meet.
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        format!(
            "{{\"secrets\": {{\"DECLARED\": {{}}}}, \"stores\": {{\"daemon\": \
             {{\"enabled\": true, \"socket\": \"{}\"}}}}}}",
            socket.display()
        ),
    )
    .expect("write the config");
    let reply: &'static [u8] = b"{\"v\":1,\"status\":\"info\",\"names\":[\"MINTED\"]}\n";
    let server = stand_in(&socket, Some(reply));
    let python = answers(&[request(
        "served.served",
        &json!([config.to_string_lossy(), Value::Null]),
        &host,
    )])
    .remove(0);
    server.join().expect("the stand-in ran");
    let server = stand_in(&socket, Some(reply));
    let rust = served::served(&config, None, &host).expect("served");
    server.join().expect("the stand-in ran");
    assert_eq!(
        python,
        json!({"result": {"names": ["DECLARED", "MINTED"], "complete": true}})
    );
    assert_eq!(
        rust.names,
        BTreeSet::from(["DECLARED".to_owned(), "MINTED".to_owned()])
    );
    assert!(rust.complete);

    // Whether the daemon is in play is Python's truthiness of `enabled`. With
    // nothing listening, a daemon in play makes the answer incomplete and one
    // out of play leaves it complete, so each spelling shows which it was.
    let _ = std::fs::remove_file(&socket);
    let mut configs = Vec::new();
    for enabled in [
        "true", "false", "0", "1", "0.0", "-0.0", "\"\"", "\"no\"", "[]", "[0]", "{}", "null",
    ] {
        let path = dir.join(format!("config-{}.json", configs.len()));
        std::fs::write(
            &path,
            format!(
                "{{\"secrets\": {{\"DECLARED\": {{}}}}, \"stores\": {{\"daemon\": \
                 {{\"enabled\": {enabled}, \"socket\": \"{}\"}}}}}}",
                socket.display()
            ),
        )
        .expect("write a config");
        configs.push(path);
    }
    let requests: Vec<Value> = configs
        .iter()
        .map(|c| {
            request(
                "served.served",
                &json!([c.to_string_lossy(), Value::Null]),
                &host,
            )
        })
        .collect();
    let python = answers(&requests);
    let mut complete = 0;
    for (config, python) in configs.iter().zip(python) {
        let rust = answer(
            "served.served",
            &[json!(config.to_string_lossy()), Value::Null],
            &host,
        );
        assert_eq!(Some(&python), rust.as_ref(), "{}", config.display());
        complete += usize::from(python["result"]["complete"] == json!(true));
    }
    assert_eq!(
        complete, 8,
        "the eight falsy spellings are the ones out of play"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_path_functions_never_panic_on_arbitrary_strings() {
    let tree = Tree::build("fuzz");
    let hosts = tree.hosts();
    let mut rng = Rng::new(0xf022_0003);
    let defaults = keyless::hook::config::Config::default();
    let mut ran = 0usize;
    for _ in 0..20_000 {
        let len = rng.below(24);
        let s: String = (0..len)
            .map(|_| {
                let r = rng.next();
                match r % 6 {
                    0 => char::from(b"*?[]!-~$/.'\"\\{}"[(r >> 8) as usize % 15]),
                    1 => char::from_u32(((r >> 8) % 0x11_0000) as u32).unwrap_or('x'),
                    2 => ['\0', '\n', '\r', '\u{1c}', '\u{a0}', ' '][(r >> 8) as usize % 6],
                    _ => char::from(b'a' + ((r >> 8) % 26) as u8),
                }
            })
            .collect();
        let host = rng.pick(&hosts);
        let cwd = if rng.below(2) == 0 {
            tree.path()
        } else {
            s.clone()
        };
        let _ = secretpaths::expansions_spanned(&s, &cwd, true, host);
        let _ = secretpaths::resolve(&s, &cwd, host);
        let _ =
            secretpaths::is_protected(&s, &cwd, &defaults.protected, &defaults.allowed, true, host);
        let _ = secretpaths::is_allowed(&s, &cwd, &[Value::String(s.clone())], false, host);
        let _ = scriptpaths::resolve(&s, &cwd, host);
        let _ = targets::reader_class(&s);
        let _ = keyless::hook::pyos::normpath(&s);
        let _ = keyless::hook::pyos::fnmatch(&cwd, &s);
        ran += 1;
    }
    assert_eq!(ran, 20_000);
}
