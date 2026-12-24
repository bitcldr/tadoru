//! A fake web server of blocklists on loopback, over HTTPS.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// The most time of one read of a connection, so that no silent client keeps a thread.
const QUIET: Duration = Duration::from_secs(10);

/// A list, and the entity tag that names this text of it.
struct List {
    tag: &'static str,
    text: &'static str,
}

#[derive(Default)]
struct Held {
    /// The lists by their path. A path that is not here gets the status 500.
    lists: HashMap<&'static str, List>,
    /// The path of each request that came, with the status that it got.
    answered: Vec<(String, u16)>,
}

/// The web server. Its threads run until the test process ends.
pub struct Publisher {
    address: SocketAddr,
    held: Arc<Mutex<Held>>,
}

impl Publisher {
    /// A web server that shows the certificate of `tls` and holds no list.
    pub fn start(tls: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener of the web server");
        let address = listener.local_addr().expect("its address");
        let held: Arc<Mutex<Held>> = Arc::default();
        let kept = Arc::clone(&held);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tls, held) = (Arc::clone(&tls), Arc::clone(&kept));
                // A client that refuses the certificate ends its own connection alone.
                std::thread::spawn(move || answer(stream, tls, &held));
            }
        });
        Self { address, held }
    }

    /// The URL of `path`, which starts with a slash.
    pub fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.address)
    }

    /// Hold `text` at `path` from now on, with `tag` for this text.
    pub fn publish(&self, path: &'static str, tag: &'static str, text: &'static str) {
        locked(&self.held).lists.insert(path, List { tag, text });
    }

    /// Answer `path` with the status 500 from now on.
    pub fn withdraw(&self, path: &str) {
        locked(&self.held).lists.remove(path);
    }

    /// The status of each answer for `path` so far, in their order.
    pub fn answered(&self, path: &str) -> Vec<u16> {
        locked(&self.held)
            .answered
            .iter()
            .filter(|(asked, _)| asked == path)
            .map(|&(_, status)| status)
            .collect()
    }
}

fn locked(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Answer one request on `stream`. An error ends the connection, and the client reports it.
fn answer(stream: TcpStream, tls: Arc<ServerConfig>, held: &Mutex<Held>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(QUIET))?;
    let connection = ServerConnection::new(tls).map_err(std::io::Error::other)?;
    let mut stream = BufReader::new(StreamOwned::new(connection, stream));
    let mut line = String::new();
    stream.read_line(&mut line)?;
    let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut known = None;
    loop {
        line.clear();
        if stream.read_line(&mut line)? <= 2 {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("if-none-match")
        {
            known = Some(value.trim().to_owned());
        }
    }
    let (status, tag, text) = {
        let mut held = locked(held);
        let answer = match held.lists.get(path.as_str()) {
            None => (500, "\"none\"", ""),
            Some(list) if known.as_deref() == Some(list.tag) => (304, list.tag, ""),
            Some(list) => (200, list.tag, list.text),
        };
        // Before the answer goes out, so a client that has its answer finds it here.
        held.answered.push((path, answer.0));
        answer
    };
    let stream = stream.get_mut();
    // A 304 has no body, and a length on it is the one of the list, so it has none here.
    let length = match status {
        304 => String::new(),
        _ => format!("Content-Length: {}\r\n", text.len()),
    };
    write!(
        stream,
        "HTTP/1.1 {status} Fake\r\nETag: {tag}\r\n{length}Connection: close\r\n\r\n{text}"
    )?;
    stream.conn.send_close_notify();
    stream.flush()
}
