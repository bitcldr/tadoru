//! The tests of `scripts/fetch-console.sh` and `scripts/pin-local-console.sh`. They live here, beside the reader of the pin, because
//! a pin that `--pin` writes must be one that `Pin::read` takes, and `check` is a module of the
//! tests alone. Each test copies the script into a temporary tree of the repository, so it never
//! touches the real `console.toml` or `unpacked/`. It serves a release at the path of a release on
//! GitHub from a local HTTPS server, with a certificate made for the test, and passes the CA to the
//! script in `TADORU_CONSOLE_CA`. A test is skipped, and says so, where `bash`, `curl`, `unzip`,
//! `python3`, or `sha256sum` and `shasum` are missing, where the machine has no UTF-8 locale, where
//! it runs as root and so reads a file of mode 000, and where `unzip` or `curl` does not read the
//! variable or the file that a test shows it ignoring. With `TADORU_REQUIRE_FETCH_TESTS=1`, as CI
//! sets it, each of those skips fails the test instead.

#![allow(clippy::expect_used)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::check::Pin;

const VERSION: &str = "0.1.0";
const RELEASE: &str = "TadoruDNS/tadoru-console/releases/download/v0.1.0";
const ZIP: &str = "tadoru-console-0.1.0.zip";
const CHUNK: &str = "_next/static/chunks/app/(dashboard)/page-1a2b.js";
const FILE: u32 = 0o100_644;
/// The token that the stand-in of the GitHub API takes.
const TOKEN: &str = "ghp_TadoruTest0123";

/// Serves a directory over HTTPS on 127.0.0.1, with the certificate and key named. A path under
/// `/moved/` answers 302 to the same path over plain HTTP.
///
/// It also plays the GitHub API under `/api`, for the token `TOKEN`. The release of a tag lists the
/// files of its directory as assets, in pretty JSON with an uploader, as the API does. An asset
/// with `Accept: application/octet-stream` answers 302 to `/objects/` on the host `localhost`,
/// which serves the file. With the file `private` in the root, a plain download of a release
/// answers 404. Each request goes into the log as its path, whether it had the token, whether it
/// had any `Authorization`, and its Accept header.
const SERVE: &str = r#"
import functools, http.server, json, os, ssl, sys
root, chain, key, log = sys.argv[1:5]
assets = {}
class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def answer(self, status, body=b"", location=None):
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        auth = self.headers.get("Authorization")
        with open(log, "a") as out:
            out.write("%s token=%s auth=%s accept=%s\n" % (self.path, auth == "Bearer ghp_TadoruTest0123", auth is not None, self.headers.get("Accept")))
        parts = self.path.split("/")
        if self.path.startswith("/moved/"):
            self.answer(302, location="http://127.0.0.1:%d/%s" % (port, self.path[7:]))
        elif self.path.startswith("/api/"):
            if auth != "Bearer ghp_TadoruTest0123":
                self.answer(404)
            elif parts[5:7] == ["releases", "tags"]:
                owner, repo, tag = parts[3], parts[4], parts[7]
                folder = os.path.join(root, owner, repo, "releases", "download", tag)
                if not os.path.isdir(folder):
                    return self.answer(404)
                base = "https://127.0.0.1:%d/api/repos/%s/%s" % (port, owner, repo)
                user = {"login": "bot", "id": 1, "url": "https://127.0.0.1/api/users/bot"}
                listed = []
                for at, name in enumerate(sorted(os.listdir(folder)), start=70):
                    assets[str(at)] = "/".join([owner, repo, "releases", "download", tag, name])
                    listed.append({"url": "%s/releases/assets/%d" % (base, at), "id": at,
                        "node_id": "N%d" % at, "name": name, "label": "", "uploader": user,
                        "browser_download_url": "https://127.0.0.1/%s" % assets[str(at)]})
                release = {"url": base + "/releases/1", "assets_url": base + "/releases/1/assets",
                    "author": user, "name": tag, "assets": listed}
                self.answer(200, json.dumps(release, indent=2).encode())
            elif parts[5:7] == ["releases", "assets"] and parts[7] in assets:
                if self.headers.get("Accept") != "application/octet-stream":
                    return self.answer(415)
                self.answer(302, location="https://localhost:%d/objects/%s" % (port, assets[parts[7]]))
            else:
                self.answer(404)
        elif self.path.startswith("/objects/"):
            self.path = self.path[8:]
            super().do_GET()
        elif os.path.exists(os.path.join(root, "private")):
            self.answer(404)
        else:
            super().do_GET()
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=root))
port = server.server_address[1]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(chain, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
print(port, flush=True)
server.serve_forever()
"#;

/// Writes a zip of the entries that its input lists as JSON: a name, the bytes and the mode.
const ZIP_UP: &str = r#"
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as archive:
    for entry in json.load(sys.stdin):
        info = zipfile.ZipInfo(entry["name"], date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = entry["mode"] << 16
        archive.writestr(info, bytes(entry["body"]))
"#;

/// One entry of a zip: its name, its bytes and its Unix mode.
type Entry = (String, Vec<u8>, u32);

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sh(command: &str) -> Option<String> {
    let output = Command::new("sh").args(["-c", command]).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Where a tool is, if it is there.
fn which(tool: &str) -> Option<String> {
    sh(&format!("command -v {tool}"))
}

/// Whether a missing tool fails a test rather than skipping it, as CI asks.
fn required() -> bool {
    std::env::var("TADORU_REQUIRE_FETCH_TESTS").is_ok_and(|v| v == "1")
}

/// Skips a test with a message, or fails it where skips are not allowed.
fn skip(reason: &str) {
    assert!(!required(), "the test of scripts/fetch-console.sh {reason}");
    eprintln!("skipped: the test of scripts/fetch-console.sh {reason}");
}

/// A locale of UTF-8 that this machine has, for the script.
/// With no `locale` command, the script reads the name of the locale, so the first one serves.
fn utf8_locale() -> Option<&'static str> {
    let candidates = ["C.UTF-8", "en_US.UTF-8"];
    if which("locale").is_none() {
        return candidates.first().copied();
    }
    candidates.into_iter().find(|locale| {
        Command::new("locale")
            .arg("charmap")
            .env("LC_ALL", locale)
            .output()
            .is_ok_and(|output| {
                let charmap = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
                charmap.contains("utf-8") || charmap.contains("utf8")
            })
    })
}

/// The tool that is missing, if one is.
fn missing() -> Option<&'static str> {
    let tools = ["bash", "curl", "unzip", "python3"];
    if let Some(tool) = tools.into_iter().find(|tool| which(tool).is_none()) {
        return Some(tool);
    }
    (which("sha256sum").is_none() && which("shasum").is_none()).then_some("sha256sum or shasum")
}

/// Waits for a child, which leads its own process group, up to a deadline. After it, kills the
/// whole group, so a curl or an unzip that the script started goes too, and reaps the child.
fn finish(mut child: Child, stdout: &Path, stderr: &Path) -> Output {
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().expect("the script runs") {
            break status;
        }
        if Instant::now() > deadline {
            let group = format!("-{}", child.id());
            let _ = Command::new("kill")
                .args(["-s", "KILL", "--", &group])
                .status();
            let _ = child.kill();
            let _ = child.wait();
            panic!("the script ran past its deadline");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: fs::read(stdout).expect("the output"),
        stderr: fs::read(stderr).expect("the errors"),
    }
}

/// The server, killed and reaped when it drops, however the test ends.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A temporary tree with the script, a local release and the server that serves it. The server
/// drops first, then the tree.
struct Release {
    /// Held for its drop alone.
    _server: Server,
    port: u16,
    locale: &'static str,
    root: tempfile::TempDir,
}

impl Release {
    /// Starts the tree, or `None` with the reason printed, where a tool is missing.
    fn start(files: &[Entry]) -> Option<Release> {
        if let Some(tool) = missing() {
            skip(&format!("needs {tool}"));
            return None;
        }
        let Some(locale) = utf8_locale() else {
            skip("needs a UTF-8 locale, C.UTF-8 or en_US.UTF-8");
            return None;
        };
        let root = tempfile::tempdir().expect("a temporary directory");
        let at = |path: &str| root.path().join(path);
        for directory in ["repo/scripts", "repo/crates/console-files", "bin"] {
            fs::create_dir_all(at(directory)).expect("a directory");
        }
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/fetch-console.sh");
        fs::copy(script, at("repo/scripts/fetch-console.sh")).expect("the script");
        let local =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pin-local-console.sh");
        fs::copy(local, at("repo/scripts/pin-local-console.sh")).expect("the local script");

        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("a CA");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        // A name of its own, or the leaf, which rcgen names the same, looks self-signed.
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Tadoru test CA");
        let ca = params.self_signed(&key).expect("the CA signs");
        let issuer = rcgen::Issuer::new(params, key);
        let leaf_key = rcgen::KeyPair::generate().expect("a key");
        let leaf =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
                .expect("a leaf")
                .signed_by(&leaf_key, &issuer)
                .expect("the CA signs the leaf");
        fs::write(at("ca.pem"), ca.pem()).expect("the CA");
        fs::write(at("leaf.pem"), leaf.pem()).expect("the leaf");
        fs::write(at("leaf.key"), leaf_key.serialize_pem()).expect("the key");

        fs::create_dir_all(at(&format!("www/{RELEASE}"))).expect("the release directory");
        let mut server = Server(
            Command::new("python3")
                .args(["-c", SERVE])
                .arg(at("www"))
                .arg(at("leaf.pem"))
                .arg(at("leaf.key"))
                .arg(at("requests"))
                .stdout(Stdio::piped())
                .spawn()
                .expect("python3 starts"),
        );
        let stdout = server.0.stdout.take().expect("the output of the server");
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = send.send(line);
        });
        let line = receive
            .recv_timeout(Duration::from_secs(20))
            .expect("the server prints its port in time");
        let port = line.trim().parse().expect("a port");
        let release = Release {
            _server: server,
            port,
            locale,
            root,
        };
        release.publish(files);
        // No token of the machine reaches a test: a `gh` that knows none stands first.
        release.shim("gh", "exit 1");
        Some(release)
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path)
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/{RELEASE}/{ZIP}", self.port)
    }

    /// Writes the zip of these entries, and its `.sha256`, and returns the digest of the zip.
    fn publish(&self, entries: &[Entry]) -> String {
        let zip = self.path(&format!("www/{RELEASE}/{ZIP}"));
        let list: Vec<serde_json::Value> = entries
            .iter()
            .map(|(name, body, mode)| serde_json::json!({"name": name, "body": body, "mode": mode}))
            .collect();
        let mut writer = Command::new("python3")
            .args(["-c", ZIP_UP])
            .arg(&zip)
            .stdin(Stdio::piped())
            .spawn()
            .expect("python3 runs");
        writer
            .stdin
            .take()
            .expect("the input of python3")
            .write_all(serde_json::Value::Array(list).to_string().as_bytes())
            .expect("the list of entries");
        assert!(
            writer.wait().expect("python3 ends").success(),
            "the zip is written"
        );
        let digest = hex(&fs::read(&zip).expect("the zip"));
        self.sha256_file(&format!("{digest}  {ZIP}\n"));
        digest
    }

    fn sha256_file(&self, text: &str) {
        fs::write(self.path(&format!("www/{RELEASE}/{ZIP}.sha256")), text).expect("the .sha256");
    }

    fn pin_text(&self, text: &str) {
        fs::write(self.path("repo/crates/console-files/console.toml"), text).expect("the pin");
    }

    /// Writes a pin of the release with this digest of the zip and no list of files, which the
    /// script does not read.
    fn pin(&self, digest: &str) {
        let url = self.url();
        self.pin_text(&format!(
            "version = \"{VERSION}\"\nurl = \"{url}\"\nsha256 = \"{digest}\"\n"
        ));
    }

    fn zip_digest(&self) -> String {
        hex(&fs::read(self.path(&format!("www/{RELEASE}/{ZIP}"))).expect("the zip"))
    }

    /// A tool that the script finds before the real one on its `PATH`.
    fn shim(&self, tool: &str, body: &str) {
        let path = self.path(&format!("bin/{tool}"));
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the shim");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("the mode");
    }

    /// The script with the CA, the releases of the test and the shims.
    fn script(&self, args: &[&str]) -> Command {
        self.named("fetch-console.sh", args)
    }

    fn named(&self, script: &str, args: &[&str]) -> Command {
        self.named_with(&[], script, args)
    }

    /// `named`, with options of bash before the script, such as `-x`.
    fn named_with(&self, bash: &[&str], script: &str, args: &[&str]) -> Command {
        let mut command = Command::new("bash");
        command
            .args(bash)
            .arg(self.path(&format!("repo/scripts/{script}")))
            .args(args)
            .env("TADORU_CONSOLE_CA", self.path("ca.pem"))
            .env(
                "TADORU_CONSOLE_RELEASES",
                format!("https://127.0.0.1:{}/TadoruDNS/tadoru-console", self.port),
            )
            .env(
                "TADORU_CONSOLE_API",
                format!("https://127.0.0.1:{}/api", self.port),
            )
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env_remove("TADORU_CONSOLE_TEST_TOKEN")
            .env("CURL_HOME", self.path("bin"))
            .env("LC_ALL", self.locale)
            .env("LANG", self.locale)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.path("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        command
    }

    fn finish(&self, mut command: Command) -> Output {
        let (stdout, stderr) = (self.path("stdout"), self.path("stderr"));
        let child = command
            .process_group(0)
            .stdout(fs::File::create(&stdout).expect("a file for the output"))
            .stderr(fs::File::create(&stderr).expect("a file for the errors"))
            .spawn()
            .expect("bash runs the script");
        finish(child, &stdout, &stderr)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.finish(self.script(args))
    }

    fn unpacked(&self, path: &str) -> PathBuf {
        self.path(&format!("repo/crates/console-files/unpacked/{path}"))
    }

    fn pinned(&self) -> Option<String> {
        fs::read_to_string(self.path("repo/crates/console-files/console.toml")).ok()
    }

    /// What stands in the directory of the crate, so a test sees that no work directory is left.
    fn crate_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.path("repo/crates/console-files"))
            .expect("the crate directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }
}

fn file(name: &str, body: &[u8]) -> Entry {
    (name.to_owned(), body.to_vec(), FILE)
}

fn console() -> Vec<Entry> {
    vec![
        file("index.html", b"<html>home</html>"),
        file("404.html", b"<html>missing</html>"),
        file("csp-hashes.json", br#"{"script-src": [], "style-src": []}"#),
        file(CHUNK, b"console.log(1)"),
        file("ja/ページ/index.html", b"<html>ja</html>"),
        file("say \"hi\".txt", b"hi"),
    ]
}

fn with(extra: Entry) -> Vec<Entry> {
    let mut entries = console();
    entries.push(extra);
    entries
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The run failed, and its message holds this text.
fn fails_with(output: &Output, text: &str) {
    assert!(
        !output.status.success(),
        "the run fails, with {text:?}: {}",
        stderr(output)
    );
    assert!(
        stderr(output).contains(text),
        "{text:?} in {}",
        stderr(output)
    );
}

/// A shim of `unzip` that leaves a mark each time it runs.
fn marking_unzip(release: &Release) {
    let real = which("unzip").expect("unzip");
    let mark = release.path("unzip-ran");
    release.shim(
        "unzip",
        &format!("touch '{}'\nexec '{real}' \"$@\"", mark.display()),
    );
}

#[test]
fn a_run_unpacks_the_pinned_release_and_a_second_run_replaces_it() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    release.pin(&release.zip_digest());
    let output = release.run(&[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read(release.unpacked("index.html")).expect("index.html"),
        b"<html>home</html>"
    );
    assert_eq!(
        fs::read(release.unpacked(CHUNK)).expect("the chunk"),
        b"console.log(1)"
    );

    fs::write(release.unpacked("stray.js"), "left over").expect("a stray file");
    let output = release.run(&[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !release.unpacked("stray.js").exists(),
        "the directory is replaced whole"
    );
    assert!(release.unpacked("404.html").exists());
    assert_eq!(release.crate_entries(), ["console.toml", "unpacked"]);
}

#[test]
fn a_zip_whose_digest_differs_unpacks_nothing() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    marking_unzip(&release);
    release.pin(&release.zip_digest());
    let output = release.run(&[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let mark = release.path("unzip-ran");
    assert!(mark.exists(), "the shim of unzip runs");
    fs::remove_file(&mark).expect("the mark goes");

    let mut changed = console();
    changed[0] = file("index.html", b"<html>another</html>");
    release.publish(&changed);
    fails_with(&release.run(&[]), "Nothing was unpacked");
    assert!(!mark.exists(), "unzip never ran");
    assert_eq!(
        fs::read(release.unpacked("index.html")).expect("index.html"),
        b"<html>home</html>",
        "the old directory stays as it was"
    );
    assert_eq!(release.crate_entries(), ["console.toml", "unpacked"]);
}

#[test]
fn a_pin_run_writes_a_pin_that_the_reader_takes() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let output = release.run(&["--pin", VERSION]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = release.pinned().expect("the pin");
    let pin = Pin::read(&text).expect("the reader takes the pin");
    assert_eq!(pin.version(), VERSION);
    assert_eq!(pin.url(), release.url());
    let mut listed: Vec<(String, String)> = console()
        .into_iter()
        .map(|(path, body, _)| (path, hex(&body)))
        .collect();
    listed.sort();
    for (path, digest) in &listed {
        assert!(
            text.contains(&format!("path = {path:?}\nsha256 = \"{digest}\"\n")),
            "{path} is pinned with its digest:\n{text}"
        );
    }
    let order: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("path = "))
        .collect();
    let sorted: Vec<String> = listed.iter().map(|(path, _)| format!("{path:?}")).collect();
    assert_eq!(order, sorted, "the paths are sorted by byte");
    assert!(release.unpacked("index.html").exists());

    // The pin it wrote is the pin a run with no argument fetches.
    let output = release.run(&[]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn a_zip_that_differs_from_its_sha256_file_writes_no_pin() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    marking_unzip(&release);
    release.sha256_file(&format!("{}  {ZIP}\n", "0f".repeat(32)));
    fails_with(&release.run(&["--pin", VERSION]), "Nothing was unpacked");
    assert!(!release.path("unzip-ran").exists(), "unzip never ran");
    assert_eq!(release.crate_entries(), Vec::<String>::new());
}

#[test]
fn a_sha256_file_of_another_shape_is_refused() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let digest = release.zip_digest();
    for text in [
        format!("{digest}\n"),
        format!("{digest}  tadoru-console-0.2.0.zip\n"),
        format!("{}  {ZIP}\n", digest.to_uppercase()),
        format!("{digest}  {ZIP}\n{digest}  {ZIP}\n"),
        format!("{digest}  {ZIP}\n\n"),
        String::new(),
    ] {
        release.sha256_file(&text);
        fails_with(&release.run(&["--pin", VERSION]), ".sha256 is not one line");
        assert!(release.pinned().is_none());
    }
    // A .sha256 file is read up to 4096 bytes.
    release.sha256_file(&format!("{digest}  {ZIP}{}\n", " ".repeat(5000)));
    fails_with(&release.run(&["--pin", VERSION]), "could not download");
    // The way `sha256sum --binary` writes it.
    release.sha256_file(&format!("{digest} *{ZIP}\n"));
    let output = release.run(&["--pin", VERSION]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn a_pin_or_a_base_that_is_not_https_is_refused() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let http = release.url().replace("https://", "http://");
    let zero = "0f".repeat(32);
    let wrong = [
        http,
        release.url().replace(&format!(":{}", release.port), ":0"),
        format!("https://127.0.0.1:99999/{RELEASE}/{ZIP}"),
        release.url().replace("TadoruDNS", ".."),
    ];
    for url in wrong {
        release.pin_text(&format!(
            "version = \"{VERSION}\"\nurl = \"{url}\"\nsha256 = \"{zero}\"\n"
        ));
        fails_with(&release.run(&[]), "the url of");
    }

    let mut command = release.script(&["--pin", VERSION]);
    command.env(
        "TADORU_CONSOLE_RELEASES",
        "http://127.0.0.1/TadoruDNS/tadoru-console",
    );
    fails_with(&release.finish(command), "TADORU_CONSOLE_RELEASES");
    assert!(!release.unpacked("").exists());

    // A URL with no port passes the check and reaches the download. A shim of curl records the
    // URL it was given and fails, so no port is touched.
    let portless = format!("https://127.0.0.1/{RELEASE}/{ZIP}");
    release.pin_text(&format!(
        "version = \"{VERSION}\"\nurl = \"{portless}\"\nsha256 = \"{zero}\"\n"
    ));
    let record = release.path("curl-args");
    release.shim(
        "curl",
        &format!("printf '%s\\n' \"$@\" > '{}'\nexit 1", record.display()),
    );
    fails_with(&release.run(&[]), "could not download https://127.0.0.1/");
    let args = fs::read_to_string(&record).expect("curl was asked");
    assert_eq!(args.lines().last(), Some(portless.as_str()));
}

#[test]
fn a_pin_is_read_line_by_line_and_once() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let (url, digest) = (release.url(), release.zip_digest());
    release.pin_text(&format!(
        "version = \"{VERSION}\"\nurl = \"\"\nurl = \"{url}\"\nsha256 = \"{digest}\"\n"
    ));
    fails_with(&release.run(&[]), "names url twice");
    // A last line with no end of line still counts.
    release.pin_text(&format!(
        "version = \"{VERSION}\"\nurl = \"{url}\"\nsha256 = \"{digest}\""
    ));
    let output = release.run(&[]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn unzip_takes_no_options_from_the_environment() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    // `-j` drops the directories of each name, so the chunk would land at the top. The control
    // shows that this unzip reads `UNZIP` at all.
    let control = release.path("control");
    let honored = Command::new("unzip")
        .args(["-q", "-o"])
        .arg(release.path(&format!("www/{RELEASE}/{ZIP}")))
        .arg("-d")
        .arg(&control)
        .env("UNZIP", "-j")
        .status()
        .is_ok_and(|status| status.success())
        && control.join("page-1a2b.js").exists();
    if !honored {
        skip("needs an unzip that reads UNZIP, or it shows nothing");
        return;
    }
    release.pin(&release.zip_digest());
    let mut command = release.script(&[]);
    command.env("UNZIP", "-j").env("UNZIPOPT", "-j");
    let output = release.finish(command);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(release.unpacked(CHUNK).exists(), "the directories stay");
}

#[test]
fn a_name_that_climbs_out_unpacks_nothing() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    for name in [
        "../../../../../escape.txt",
        "/escape.txt",
        "a/../../escape.txt",
    ] {
        release.publish(&with(file(name, b"out")));
        let mut command = release.script(&["--pin", VERSION]);
        command.env("UNZIP", "-:").env("UNZIPOPT", "-:");
        fails_with(&release.finish(command), "climbs out of its directory");
        for outside in ["escape.txt", "repo/escape.txt", "repo/crates/escape.txt"] {
            assert!(
                !release.path(outside).exists(),
                "{name}: {outside} stays unwritten"
            );
        }
        assert!(release.pinned().is_none());
        assert!(!release.unpacked("").exists());
    }
}

#[test]
fn a_curlrc_cannot_turn_off_the_check_of_the_certificate() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    fs::write(release.path("bin/.curlrc"), "insecure\n").expect("a .curlrc");
    // The control shows that this curl reads the .curlrc and takes the server without the CA.
    let honored = Command::new("curl")
        .args([
            "--silent",
            "--fail",
            "--output",
            "/dev/null",
            &release.url(),
        ])
        .env("CURL_HOME", release.path("bin"))
        .status()
        .is_ok_and(|status| status.success());
    if !honored {
        skip("needs a curl that reads CURL_HOME/.curlrc, or it shows nothing");
        return;
    }
    let mut command = release.script(&["--pin", VERSION]);
    command.env_remove("TADORU_CONSOLE_CA");
    fails_with(&release.finish(command), "could not download");
    assert!(release.pinned().is_none());
}

#[test]
fn a_redirect_to_http_is_refused() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let mut command = release.script(&["--pin", VERSION]);
    command.env(
        "TADORU_CONSOLE_RELEASES",
        format!("https://127.0.0.1:{}/moved/tadoru-console", release.port),
    );
    let output = release.finish(command);
    fails_with(&output, "could not download");
    // curl names the protocol it refused, rather than failing at the TLS port.
    assert!(
        stderr(&output).contains("Protocol \"http\""),
        "{}",
        stderr(&output)
    );
    assert!(release.pinned().is_none());
}

#[test]
fn a_file_that_cannot_be_read_writes_no_pin() {
    if sh("id -u").as_deref() == Some("0") {
        skip("cannot make a file that root cannot read");
        return;
    }
    let Some(release) = Release::start(&with(("locked.js".to_owned(), b"x".to_vec(), 0o100_000)))
    else {
        return;
    };
    fails_with(&release.run(&["--pin", VERSION]), "could not read");
    assert!(release.pinned().is_none());
    assert!(!release.unpacked("").exists());
}

#[test]
fn a_pin_run_refuses_what_the_reader_would_refuse() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let link = ("link.js".to_owned(), b"index.html".to_vec(), 0o120_777);
    let mut no_404 = console();
    no_404.remove(1);
    let many: Vec<Entry> = (0..4096)
        .map(|n| file(&format!("f/{n}.js"), b"x"))
        .chain(console())
        .collect();
    // Each segment fits a file system; the whole is 515 bytes.
    let long = format!(
        "{}/{}/{}.js",
        "a".repeat(200),
        "b".repeat(200),
        "c".repeat(110)
    );
    // 174 characters of three bytes each and five of one: 527 bytes, under 512 characters.
    let wide = format!(
        "{}/{}/{}.js",
        "あ".repeat(80),
        "い".repeat(80),
        "う".repeat(14)
    );
    let cases = [
        (with(link), "holds a link"),
        (with(file(&wide, b"x")), "more than 512 bytes"),
        // unzip writes a control character as `^` and a letter, so `#` and a space stand in for it.
        (with(file("a b#.js", b"x")), "or \\: a\\ b#.js"),
        (with(file("app.exe.png.bin", b"x")), "outside the table"),
        (with(file("README", b"x")), "no extension"),
        (with(file("100%.js", b"x")), "a control character, %"),
        (with(file(&long, b"x")), "more than 512 bytes"),
        (no_404, "no 404.html"),
        (many, "more than 4096 files"),
    ];
    for (entries, message) in cases {
        release.publish(&entries);
        let output = release.run(&["--pin", VERSION]);
        fails_with(&output, message);
        // The name is quoted, so a control character in it cannot forge a line of its own.
        assert_eq!(stderr(&output).lines().count(), 1, "{}", stderr(&output));
        assert!(release.pinned().is_none(), "{message}: no pin");
        assert!(
            !release.unpacked("").exists(),
            "{message}: nothing unpacked"
        );
    }
}

#[test]
fn a_locale_that_is_not_utf8_is_refused() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let mut command = release.script(&["--pin", VERSION]);
    command.env("LC_ALL", "C").env("LANG", "C");
    fails_with(&release.finish(command), "needs a UTF-8 locale");
    assert!(release.pinned().is_none());
}

#[test]
fn a_run_names_a_work_directory_left_behind() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let stale = release.path("repo/crates/console-files/unpacked.work.stale");
    fs::create_dir(&stale).expect("a stale work directory");
    let output = release.run(&["--pin", VERSION]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(&format!("{} is left", stale.display())),
        "{}",
        stderr(&output)
    );
}

/// A shim of `mv` that does `action` where its two arguments match `pattern`, as `$1|$2`, and the
/// real rename otherwise. `$real` in the action is the real `mv`.
fn mv_shim(release: &Release, pattern: &str, action: &str) {
    let real = which("mv").expect("mv");
    release.shim(
        "mv",
        &format!(
            "real='{real}'\ncase \"$1|$2\" in {pattern}) {action} ;; esac\nexec \"$real\" \"$@\""
        ),
    );
}

/// Each way a run of `--pin` can stop after its first rename, before it finishes: a failed rename,
/// a rename that renamed and then failed, and a signal. Each one puts the old console and the old
/// pin back, and leaves no new file.
#[test]
fn a_run_that_stops_puts_the_old_console_and_pin_back() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    // A quoted `|`, as `case` reads a bare one as "or".
    const SECOND: &str = "*/unpacked.work.*/unpacked'|'*";
    const PIN: &str = "*'|'*/console-files/console.toml";
    let cases = [
        (SECOND, "exit 1"),
        (SECOND, "\"$real\" \"$@\"; exit 1"),
        (SECOND, "kill -TERM $PPID; exit 0"),
        (PIN, "exit 1"),
        (PIN, "\"$real\" \"$@\"; exit 1"),
        (PIN, "\"$real\" \"$@\"; kill -TERM $PPID; exit 0"),
    ];

    // With no console and no pin before, nothing new is left.
    mv_shim(&release, PIN, "\"$real\" \"$@\"; exit 1");
    let output = release.run(&["--pin", VERSION]);
    fails_with(&output, "left no console and no pin");
    assert_eq!(release.crate_entries(), Vec::<String>::new());
    fs::remove_file(release.path("bin/mv")).expect("the shim goes");

    let output = release.run(&["--pin", VERSION]);
    assert!(output.status.success(), "{}", stderr(&output));
    let pin = release.pinned().expect("the pin");
    let mut changed = console();
    changed[0] = file("index.html", b"<html>another</html>");
    release.publish(&changed);
    for (pattern, action) in cases {
        mv_shim(&release, pattern, action);
        let output = release.run(&["--pin", VERSION]);
        let case = format!("{pattern} {action}: {}", stderr(&output));
        assert!(!output.status.success(), "{case}");
        assert!(
            stderr(&output).contains("put the old console back and put the old pin back"),
            "{case}"
        );
        assert_eq!(
            fs::read(release.unpacked("index.html")).expect("the old console"),
            b"<html>home</html>",
            "{case}"
        );
        assert_eq!(release.pinned().expect("the old pin"), pin, "{case}");
        assert_eq!(
            release.crate_entries(),
            ["console.toml", "unpacked"],
            "{case}"
        );
        fs::remove_file(release.path("bin/mv")).expect("the shim goes");
    }
}

/// A checkout of the console for `pin-local-console.sh`, with a `pnpm` that builds nothing but
/// copies the zip of the release into `dist/`, and a `mise` that runs what follows `--`.
fn checkout(release: &Release) -> Option<PathBuf> {
    if which("node").is_none() {
        skip("needs node");
        return None;
    }
    let dir = release.path("console");
    fs::create_dir_all(&dir).expect("the checkout");
    fs::write(
        dir.join("package.json"),
        format!("{{\"version\": \"{VERSION}\"}}\n"),
    )
    .expect("package.json");
    let zip = release.path(&format!("www/{RELEASE}/{ZIP}"));
    release.shim(
        "pnpm",
        &format!(
            "case \"$1\" in release) mkdir -p dist && cp '{}' dist/ ;; esac",
            zip.display()
        ),
    );
    release.shim("mise", "shift 4\nexec \"$@\"");
    Some(dir)
}

fn local(release: &Release, dir: &Path, extra: &[&str]) -> Output {
    let dir = dir.to_str().expect("a path");
    let mut args = extra.to_vec();
    args.push(dir);
    release.finish(release.named("pin-local-console.sh", &args))
}

#[test]
fn a_local_pin_reads_checks_and_a_second_run_needs_no_force() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let Some(dir) = checkout(&release) else {
        return;
    };
    let output = local(&release, &dir, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains("cargo build -p tadoru --features console"));
    let text = release.pinned().expect("the pin");
    assert!(text.starts_with("# A LOCAL PIN"), "{text}");
    let pin = Pin::read(&text).expect("the reader takes the pin");
    assert_eq!(pin.version(), VERSION);
    let paths: Vec<Vec<u8>> = console()
        .iter()
        .map(|(p, _, _)| p.clone().into_bytes())
        .collect();
    let bodies: Vec<Vec<u8>> = console()
        .iter()
        .map(|(p, _, _)| fs::read(release.unpacked(p)).expect("an unpacked file"))
        .collect();
    let files: Vec<(&[u8], &[u8])> = paths
        .iter()
        .zip(&bodies)
        .map(|(p, b)| (p.as_slice(), b.as_slice()))
        .collect();
    assert!(
        crate::check::check(&pin, &files).is_ok(),
        "the unpacked console passes"
    );

    let output = local(&release, &dir, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(release.pinned().as_deref(), Some(text.as_str()));
    assert_eq!(release.crate_entries(), ["console.toml", "unpacked"]);
}

#[test]
fn a_pin_that_is_not_local_is_refused_and_left_alone() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let Some(dir) = checkout(&release) else {
        return;
    };
    release.pin(&release.zip_digest());
    let before = release.pinned().expect("the pin");
    let output = local(&release, &dir, &[]);
    fails_with(&output, "is not a local pin");
    assert_eq!(release.pinned().as_deref(), Some(before.as_str()));
    assert!(!release.unpacked("").exists());
    // fetch-console.sh refuses it too, where the wrapper did not see it.
    let output = release.run(&[
        "--local",
        VERSION,
        &release
            .path(&format!("www/{RELEASE}/{ZIP}"))
            .to_string_lossy(),
    ]);
    fails_with(&output, "is not a local pin");
    assert_eq!(release.pinned().as_deref(), Some(before.as_str()));

    let output = local(&release, &dir, &["--force"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        release
            .pinned()
            .expect("the pin")
            .starts_with("# A LOCAL PIN")
    );
}

#[test]
fn a_local_run_that_stops_leaves_the_pin_and_the_console_as_they_were() {
    if sh("id -u").as_deref() == Some("0") {
        skip("cannot make a file that root cannot read");
        return;
    }
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let Some(dir) = checkout(&release) else {
        return;
    };
    let output = local(&release, &dir, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let pinned = release.pinned().expect("the pin");
    let home = fs::read(release.unpacked("index.html")).expect("index.html");
    for (entries, message) in [
        (
            with(("locked.js".to_owned(), b"x".to_vec(), 0o100_000)),
            "could not read",
        ),
        (with(file("README", b"x")), "no extension"),
    ] {
        release.publish(&entries);
        fails_with(&local(&release, &dir, &[]), message);
        assert_eq!(
            release.pinned().as_deref(),
            Some(pinned.as_str()),
            "{message}"
        );
        assert_eq!(
            fs::read(release.unpacked("index.html")).expect("index.html"),
            home
        );
        assert!(!release.unpacked("locked.js").exists());
        assert_eq!(
            release.crate_entries(),
            ["console.toml", "unpacked"],
            "{message}"
        );
    }
}

/// The release is private: a plain download answers 404.
fn private(release: &Release) {
    fs::write(release.path("www/private"), "").expect("the mark of a private release");
}

/// A shim of curl that records its arguments, its environment and its standard input, then runs
/// the real curl.
fn recording_curl(release: &Release) {
    let real = which("curl").expect("curl");
    recording_curl_then(
        release,
        &format!(
            "case \" $* \" in *' --config - '*) tee -a '{}' | exec '{real}' \"$@\" ;; *) exec '{real}' \"$@\" ;; esac",
            release.path("curl-input").display()
        ),
    );
}

/// A shim of curl that records its arguments and its environment, then runs `then`.
fn recording_curl_then(release: &Release, then: &str) {
    let (args, environment) = (release.path("curl-args"), release.path("curl-env"));
    release.shim(
        "curl",
        &format!(
            "printf '%s\\n' \"$@\" >> '{}'\nenv >> '{}'\n{then}",
            args.display(),
            environment.display()
        ),
    );
}

/// No child process got a token in its environment: curl ran, and none of the three variables
/// reached it.
fn no_token_in_the_environment(release: &Release) {
    let environment = fs::read_to_string(release.path("curl-env")).expect("curl ran");
    for name in ["GH_TOKEN=", "GITHUB_TOKEN=", "TADORU_CONSOLE_TEST_TOKEN="] {
        assert!(
            !environment.lines().any(|line| line.starts_with(name)),
            "curl inherited {name}"
        );
    }
    assert!(!environment.contains(TOKEN), "curl inherited the token");
}

fn requests(release: &Release) -> String {
    fs::read_to_string(release.path("requests")).unwrap_or_default()
}

/// No output, message, argument, file or pin of a run holds the token.
fn token_kept(release: &Release, output: &Output) {
    let mut texts = vec![
        String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr(output),
        fs::read_to_string(release.path("curl-args")).unwrap_or_default(),
    ];
    texts.extend(release.pinned());
    for text in texts {
        assert!(!text.contains(TOKEN), "the token leaked: {text}");
    }
    no_token_in_the_environment(release);
    // Only the standard input of curl carried it.
    let input = fs::read_to_string(release.path("curl-input")).unwrap_or_default();
    assert!(
        input.contains(TOKEN),
        "curl got the token on its input: {input}"
    );
    let crate_dir = release.path("repo/crates/console-files");
    let leaked = Command::new("grep")
        .args(["-rl", TOKEN])
        .arg(&crate_dir)
        .output()
        .expect("grep runs");
    assert!(leaked.stdout.is_empty(), "a file holds the token");
}

#[test]
fn a_token_reads_a_private_release_through_the_api() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    private(&release);
    recording_curl(&release);
    let mut command = release.script(&["--pin", VERSION]);
    command.env("TADORU_CONSOLE_TEST_TOKEN", TOKEN);
    let output = release.finish(command);
    assert!(output.status.success(), "{}", stderr(&output));
    let pin = release.pinned().expect("a pin");
    // The pin names the release by its URL, never the API.
    let url = format!(
        "https://127.0.0.1:{}/TadoruDNS/tadoru-console/releases/download/v{VERSION}/{ZIP}",
        release.port
    );
    assert!(pin.contains(&format!("url = \"{url}\"")), "{pin}");
    assert!(!pin.contains("/api/"), "{pin}");
    Pin::read(&pin).expect("the reader takes the pin");
    token_kept(&release, &output);
    // The token went to the API alone, and not to the host of the redirect.
    let log = requests(&release);
    let lines: Vec<&str> = log.lines().collect();
    assert!(
        lines.iter().any(|line| line
            .starts_with("/api/repos/TadoruDNS/tadoru-console/releases/tags/v0.1.0 token=True")),
        "{log}"
    );
    assert!(
        lines
            .iter()
            .filter(|line| line.starts_with("/api/") && line.contains("/assets/"))
            .count()
            == 2,
        "{log}"
    );
    for line in &lines {
        assert_eq!(
            line.starts_with("/api/"),
            line.contains("token=True"),
            "{log}"
        );
    }
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("/objects/") && line.ends_with(ZIP_LOG)),
        "{log}"
    );

    // A run with no argument takes the same way, and checks the zip against the pin.
    fs::remove_file(release.path("curl-input")).expect("the record of the input");
    let mut command = release.script(&[]);
    command.env("TADORU_CONSOLE_TEST_TOKEN", TOKEN);
    let output = release.finish(command);
    assert!(output.status.success(), "{}", stderr(&output));
    token_kept(&release, &output);
    assert!(release.unpacked("index.html").exists());
}

/// The end of the log line of the zip after the redirect: no token, and the Accept of the API.
const ZIP_LOG: &str =
    "tadoru-console-0.1.0.zip token=False auth=False accept=application/octet-stream";

/// A pin of the release on github.com, which a shim of curl stands in for: it records what it was
/// given and fails, so nothing reaches the network.
fn github_pin(release: &Release) {
    release.pin_text(&format!(
        "version = \"{VERSION}\"\nurl = \"https://github.com/{RELEASE}/{ZIP}\"\nsha256 = \"{}\"\n",
        "0f".repeat(32)
    ));
    recording_curl_then(
        release,
        &format!("cat >> '{}'\nexit 22", release.path("curl-input").display()),
    );
}

/// With no stand-in API, a real token goes to https://api.github.com alone, on the standard input
/// of curl, and to no child process in its environment. The token comes from GH_TOKEN, GITHUB_TOKEN
/// or `gh auth token`.
#[test]
fn a_real_token_goes_to_the_github_api_alone() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let tags =
        format!("https://api.github.com/repos/TadoruDNS/tadoru-console/releases/tags/v{VERSION}");
    for variable in ["GH_TOKEN", "GITHUB_TOKEN", "gh"] {
        github_pin(&release);
        for record in ["curl-args", "curl-env", "curl-input"] {
            let _ = fs::remove_file(release.path(record));
        }
        let mut command = release.script(&[]);
        command.env_remove("TADORU_CONSOLE_API");
        match variable {
            "gh" => release.shim(
                "gh",
                &format!("[ \"$*\" = 'auth token' ] && echo {TOKEN} && exit 0\nexit 1"),
            ),
            name => {
                release.shim("gh", "exit 1");
                command.env(name, TOKEN);
            }
        }
        let output = release.finish(command);
        fails_with(&output, &format!("could not download {tags}"));
        let args = fs::read_to_string(release.path("curl-args")).expect("curl ran");
        assert_eq!(args.lines().last(), Some(tags.as_str()), "{variable}");
        assert!(!args.contains(TOKEN), "{variable}");
        let input = fs::read_to_string(release.path("curl-input")).expect("the input of curl");
        assert!(
            input.contains(&format!("Bearer {TOKEN}")),
            "{variable}: {input}"
        );
        assert!(!stderr(&output).contains(TOKEN), "{variable}");
        no_token_in_the_environment(&release);
    }
    release.shim("gh", "exit 1");
}

/// Where TADORU_CONSOLE_API names a stand-in API, the script reads no real token: GH_TOKEN,
/// GITHUB_TOKEN and gh never reach it, and neither reaches a child process.
#[test]
fn a_stand_in_api_never_gets_a_real_token() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    private(&release);
    recording_curl(&release);
    let asked = release.path("gh-asked");
    release.shim("gh", &format!("touch '{}'\necho {TOKEN}", asked.display()));
    let mut command = release.script(&["--pin", VERSION]);
    command.env("GH_TOKEN", TOKEN).env("GITHUB_TOKEN", TOKEN);
    let output = release.finish(command);
    fails_with(&output, "read access");
    let log = requests(&release);
    assert!(!log.is_empty(), "the run asked the server");
    assert!(!log.contains("auth=True"), "{log}");
    assert!(!asked.exists(), "gh was asked for a token");
    assert!(
        !fs::read_to_string(release.path("curl-input"))
            .unwrap_or_default()
            .contains(TOKEN)
    );
    no_token_in_the_environment(&release);
    assert!(release.pinned().is_none());
}

#[test]
fn a_private_release_with_no_token_names_the_read_access() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    private(&release);
    fails_with(&release.run(&["--pin", VERSION]), "read access");
    assert!(release.pinned().is_none());
    // A token that the API does not take names the access too.
    let mut command = release.script(&["--pin", VERSION]);
    command.env("TADORU_CONSOLE_TEST_TOKEN", "ghp_Another0123");
    let output = release.finish(command);
    fails_with(&output, "The token has no read access");
    assert!(!stderr(&output).contains("ghp_Another0123"));
    assert!(release.pinned().is_none());
}

#[test]
fn the_api_way_keeps_every_check() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    private(&release);
    let api = |args: &[&str]| {
        let mut command = release.script(args);
        command.env("TADORU_CONSOLE_TEST_TOKEN", TOKEN);
        release.finish(command)
    };
    // A .sha256 that differs from the zip.
    release.sha256_file(&format!("{}  {ZIP}\n", "0f".repeat(32)));
    fails_with(&api(&["--pin", VERSION]), "Nothing was unpacked");
    assert!(release.pinned().is_none());
    // A release with no .sha256.
    fs::remove_file(release.path(&format!("www/{RELEASE}/{ZIP}.sha256"))).expect("the .sha256");
    fails_with(
        &api(&["--pin", VERSION]),
        "has no file tadoru-console-0.1.0.zip.sha256",
    );
    // A pin whose digest differs from the zip.
    release.pin(&"0f".repeat(32));
    fails_with(&api(&[]), "Nothing was unpacked");
    assert!(!release.unpacked("").exists());
    // A token with a character that is not a letter, a digit or _, which the message never shows.
    let mut command = release.script(&["--pin", VERSION]);
    command.env("TADORU_CONSOLE_TEST_TOKEN", "ghp_bad\"token");
    let output = release.finish(command);
    fails_with(&output, "the GitHub token holds a character");
    assert!(!stderr(&output).contains("bad\"token"));
    // An API that is not HTTPS.
    let mut command = release.script(&["--pin", VERSION]);
    command.env("TADORU_CONSOLE_TEST_TOKEN", TOKEN).env(
        "TADORU_CONSOLE_API",
        format!("http://127.0.0.1:{}/api", release.port),
    );
    fails_with(&release.finish(command), "TADORU_CONSOLE_API");
}

#[test]
fn a_token_goes_to_no_api_for_a_release_off_github_unless_one_is_named() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    let mut command = release.script(&["--pin", VERSION]);
    command
        .env("GH_TOKEN", TOKEN)
        .env_remove("TADORU_CONSOLE_API");
    let output = release.finish(command);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !requests(&release).contains("/api/"),
        "{}",
        requests(&release)
    );
}

/// A trace of the shell never shows the token: not with `bash -x`, not with xtrace in an exported
/// SHELLOPTS, and not with a BASH_ENV that turns it on. Neither the errors of the run nor a file
/// that it writes hold any part of the token. Only the standard input of curl carries it.
#[test]
fn a_trace_of_the_shell_never_shows_the_token() {
    let Some(release) = Release::start(&console()) else {
        return;
    };
    // A token of its own, whose parts appear in no path and no URL of the run.
    const TRACED: &str = "ghp_Zq8Wx3Vy7Kp2Jm5Lr9";
    let tracing = release.path("tracing.sh");
    fs::write(&tracing, "set -x\n").expect("the file of BASH_ENV");
    // Any 6 bytes of the token in a row count as a part of it.
    let parts: Vec<&str> = (0..=TRACED.len() - 6)
        .map(|at| &TRACED[at..at + 6])
        .collect();
    for way in ["bash -x", "SHELLOPTS", "BASH_ENV"] {
        github_pin(&release);
        for record in ["curl-args", "curl-env", "curl-input"] {
            let _ = fs::remove_file(release.path(record));
        }
        let mut command = match way {
            "bash -x" => release.named_with(&["-x"], "fetch-console.sh", &[]),
            _ => release.script(&[]),
        };
        command
            .env_remove("TADORU_CONSOLE_API")
            .env("GH_TOKEN", TRACED);
        match way {
            "SHELLOPTS" => command.env("SHELLOPTS", "xtrace"),
            "BASH_ENV" => command.env("BASH_ENV", &tracing),
            _ => &mut command,
        };
        let output = release.finish(command);
        let tags = format!(
            "https://api.github.com/repos/TadoruDNS/tadoru-console/releases/tags/v{VERSION}"
        );
        fails_with(&output, &format!("could not download {tags}"));
        // The control: the shell traced a command, so the trace was on.
        assert!(
            stderr(&output).lines().any(|line| line.starts_with("+ ")),
            "{way}: {}",
            stderr(&output)
        );
        let input = fs::read_to_string(release.path("curl-input")).expect("the input of curl");
        assert!(input.contains(TRACED), "{way}: curl got the token");
        let mut written = vec![
            ("stderr".to_owned(), stderr(&output)),
            (
                "stdout".to_owned(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
            ),
        ];
        for record in ["curl-args", "curl-env"] {
            written.push((
                record.to_owned(),
                fs::read_to_string(release.path(record)).unwrap_or_default(),
            ));
        }
        let mut files = vec![release.path("repo/crates/console-files")];
        while let Some(path) = files.pop() {
            match path.is_dir() {
                true => files.extend(
                    fs::read_dir(&path)
                        .expect("a directory")
                        .map(|entry| entry.expect("an entry").path()),
                ),
                false => written.push((
                    path.display().to_string(),
                    String::from_utf8_lossy(&fs::read(&path).expect("a file")).into_owned(),
                )),
            }
        }
        for (name, text) in &written {
            for part in &parts {
                assert!(
                    !text.contains(part),
                    "{way}: {name} holds {part:?} of the token"
                );
            }
        }
        no_token_in_the_environment(&release);
    }
}
