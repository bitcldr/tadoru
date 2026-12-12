//! The questions of a bench: the mix of the storage study, in the same order from the same seed in
//! every run, and the plan of a day that says which of them are rows.
//!
//! The mix: 42,384 names chosen by Zipf with s = 1.0, and 40 clients by Zipf with s = 0.8, of which
//! 25 have a name. The sources are 62 percent cache, 25 percent forwarded with a path of 1 step,
//! 5 percent recursed with a path of 2 to 4 steps, 7 percent blocked and 1 percent local.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dns_proto::Name;
use query_log::bands::{BANDS, band_of};
use query_log::testing;
use query_log::{BlockOrigin, OneIn, Privacy, QueryCount, QueryFacts, QueryRow, Source};
use tadoru_core::{ClientName, Destination, GroupName, Transport, UnixMillis};

/// 2026-12-03 00:00 UTC, in milliseconds: the first day of every bench.
pub const D1: i64 = 1_796_256_000_000;
pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 3_600_000;
pub const DAY: i64 = 86_400_000;

/// The numbers of the study, splitmix64 from a seed.
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number from 0 to 1.
    #[expect(clippy::cast_precision_loss, reason = "53 bits fit an f64")]
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    pub const fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// One of `items`.
    #[expect(clippy::cast_possible_truncation, reason = "an index below the length")]
    pub fn of<'i, T>(&mut self, items: &'i [T]) -> &'i T {
        &items[self.below(items.len() as u64) as usize]
    }
}

#[expect(clippy::cast_precision_loss, reason = "a rank of at most 42,384")]
fn zipf(n: usize, s: f64) -> Vec<f64> {
    let mut sum = 0.0;
    let mut cdf: Vec<f64> = (1..=n)
        .map(|rank| {
            sum += 1.0 / (rank as f64).powf(s);
            sum
        })
        .collect();
    cdf.iter_mut().for_each(|share| *share /= sum);
    cdf
}

fn pick(cdf: &[f64], unit: f64) -> usize {
    cdf.partition_point(|share| *share < unit)
        .min(cdf.len() - 1)
}

const SYLLABLES: &[&str] = &[
    "goo", "gle", "net", "flix", "ama", "zon", "cloud", "front", "apple", "micro", "soft", "face",
    "book", "tik", "tok", "insta", "gram", "you", "tube", "spot", "ify", "dis", "cord", "reddit",
    "track", "metric", "pixel", "ad", "serv", "sync", "data", "edge", "fast", "ly", "akam", "ai",
    "stat", "cdn", "media", "news", "shop", "pay", "bank", "mail", "game", "play", "store", "live",
];
const SUBS: &[&str] = &[
    "www",
    "api",
    "cdn",
    "m",
    "static",
    "img",
    "edge",
    "ads",
    "telemetry",
    "clients4",
    "mail",
    "login",
    "auth",
    "update",
    "push",
    "events",
    "graph",
    "s3",
    "assets",
    "video",
    "i",
    "app",
    "metrics",
    "connectivitycheck",
    "time",
    "ocsp",
    "safebrowsing",
    "pagead2",
    "sb",
    "e",
];
const TOPS: &[&str] = &[
    "com", "com", "com", "net", "org", "io", "co.uk", "de", "tv", "app", "cloud",
];
const LISTS: &[&str] = &[
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "https://adaway.org/hosts.txt",
    "https://big.oisd.nl/domainswild2",
    "https://v.firebog.net/hosts/Easyprivacy.txt",
    "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts",
    "local:custom-block",
];
const UPSTREAMS: &[&str] = &[
    "1.1.1.1:853",
    "9.9.9.9:853",
    "8.8.8.8:53",
    "[2606:4700:4700::1111]:853",
];
const NAMES: usize = 42_384;
const CLIENTS: usize = 40;

/// The generator of the questions of the study.
pub struct Mix {
    rng: Rng,
    names: Vec<(String, Name<'static>)>,
    name_cdf: Vec<f64>,
    client_cdf: Vec<f64>,
    clients: Vec<(IpAddr, Option<ClientName>)>,
    upstreams: Vec<(&'static str, Destination)>,
}

impl Mix {
    pub fn new() -> Self {
        let mut rng = Rng::new(42);
        let mut names = Vec::with_capacity(NAMES);
        let mut seen = HashSet::new();
        while names.len() < NAMES {
            let mut base = String::new();
            for _ in 0..=rng.below(3) {
                base.push_str(rng.of(SYLLABLES));
            }
            let top = *rng.of(TOPS);
            let shape = rng.unit();
            let text = if shape < 0.15 {
                format!("{base}.{top}")
            } else if shape < 0.80 {
                format!("{}.{base}.{top}", rng.of(SUBS))
            } else if shape < 0.92 {
                let hash = rng.next() & 0xff_ffff_ffff;
                format!("{hash:010x}.{}.{base}.{top}", rng.of(SUBS))
            } else {
                let (shard, node) = (rng.below(9), rng.next() & 0xffff_ffff);
                format!("r{shard}---sn-{node:08x}.{base}{}.{top}", rng.of(SYLLABLES))
            };
            if seen.insert(text.clone()) {
                let name = testing::name(&text);
                names.push((text, name));
            }
        }
        let clients = (0..CLIENTS)
            .map(|at| {
                let host = u8::try_from(10 + at).unwrap_or(u8::MAX);
                let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, host));
                let name = (at < 25)
                    .then(|| testing::client(&format!("device-{at:02}-{}", SYLLABLES[at])));
                (address, name)
            })
            .collect();
        Self {
            rng,
            names,
            name_cdf: zipf(NAMES, 1.0),
            client_cdf: zipf(CLIENTS, 0.8),
            clients,
            upstreams: UPSTREAMS
                .iter()
                .map(|text| (*text, testing::upstream(text)))
                .collect(),
        }
    }

    /// The next question of the mix, at `at`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "times of the study fit u32"
    )]
    pub fn question(&mut self, at: i64) -> QueryFacts<'static> {
        let rng = &mut self.rng;
        let (text, name) = &self.names[pick(&self.name_cdf, rng.unit())];
        let (client, client_name) = &self.clients[pick(&self.client_cdf, rng.unit())];
        let source = match rng.unit() {
            u if u < 0.62 => Source::Cache,
            u if u < 0.87 => Source::Forwarded,
            u if u < 0.92 => Source::Recursed,
            u if u < 0.99 => Source::Blocked,
            _ => Source::Local,
        };
        let qtype = match rng.unit() {
            q if q < 0.55 => 1,
            q if q < 0.85 => 28,
            q if q < 0.95 => 65,
            _ => *rng.of(&[12, 16, 33, 15]),
        };
        let mut facts = testing::facts(at, qtype, 0, source);
        facts.name = Some(name.clone());
        facts.client = Some(*client);
        facts.client_name.clone_from(client_name);
        facts.transport = Some(match rng.unit() {
            t if t < 0.85 => Transport::Udp,
            t if t < 0.90 => Transport::Tcp,
            t if t < 0.95 => Transport::Tls,
            _ => Transport::Https,
        });
        facts.answers = rng.below(4) as u32;
        let code = match rng.unit() < 0.93 {
            true => 0,
            false if rng.unit() < 0.9 => 3,
            false => 2,
        };
        facts.rcode = testing::rcode(code);
        let micros = match source {
            Source::Cache => 30 + rng.below(400),
            Source::Forwarded => 3_000 + rng.below(120_000),
            Source::Recursed => 20_000 + rng.below(400_000),
            Source::Blocked => 20 + rng.below(200),
            _ => 10 + rng.below(100),
        };
        facts.elapsed = Duration::from_micros(micros);
        match source {
            Source::Forwarded | Source::Recursed => {
                let forwarded = source == Source::Forwarded;
                let steps = if forwarded { 1 } else { 2 + rng.below(3) };
                let (upstream_text, upstream) = rng.of(&self.upstreams);
                facts.upstream = Some(upstream.clone());
                let mut path = String::from("[");
                for step in 0..steps {
                    if step > 0 {
                        path.push(',');
                    }
                    let server = match forwarded {
                        true => (*upstream_text).to_owned(),
                        false => format!(
                            "192.{}.{}.{}:53",
                            rng.below(255),
                            rng.below(255),
                            rng.below(255)
                        ),
                    };
                    let zone = match forwarded {
                        true => ".",
                        false => [".", "com.", "example.com."][(step % 3) as usize],
                    };
                    let transport = if forwarded { "tls" } else { "udp" };
                    let outcome = if step + 1 == steps {
                        "answer"
                    } else {
                        "referral"
                    };
                    path.push_str(&format!(
                        "{{\"name\":\"{text}.\",\"server\":\"{server}\",\"zone\":\"{zone}\",\
                         \"transport\":\"{transport}\",\"rtt_us\":{},\"rcode\":\"NOERROR\",\
                         \"outcome\":\"{outcome}\",\"ttl\":{},\"flags\":\"qr rd ra ad\"}}",
                        rng.below(200_000),
                        60 + rng.below(86_340)
                    ));
                }
                path.push(']');
                facts.path = Some(path);
                facts.dnssec = Some(testing::dnssec(match rng.unit() < 0.3 {
                    true => "secure",
                    false => "insecure",
                }));
                if rng.unit() < 0.12 {
                    facts.chain = Some(format!("[\"{text}.\",\"edge.{text}.\"]"));
                }
                if rng.unit() < 0.01 {
                    facts.extended_errors = Some(testing::codes(vec![22]));
                }
            }
            Source::Blocked => {
                facts.block_group = Some(testing::group("default"));
                facts.block_origin = Some(BlockOrigin::Source);
                facts.block_list = Some((*rng.of(LISTS)).to_owned());
                facts.block_rule = Some(format!("||{text}^"));
                facts.rcode = testing::rcode(3);
            }
            Source::Local => facts.authoritative = Some(true),
            _ => {}
        }
        facts.at = UnixMillis::new(at);
        facts
    }
}

/// A day of a bench: its questions, the minutes that hold them, and which of them are rows.
#[derive(Debug, Clone, Copy)]
pub struct Day {
    /// The questions of a whole day, spread flat over its minutes.
    pub rate: u64,
    /// Keep one question in this many as a row, and count the rest. 1 keeps every one.
    pub one_in: u32,
    /// The first minute of the day that holds questions, and the count of such minutes.
    pub first_minute: u32,
    pub minutes: u32,
}

impl Day {
    /// The questions of the minute `minute` of the day: the remainder carries into the next
    /// minute, so a whole day holds exactly `rate`.
    pub const fn in_minute(&self, minute: u32) -> u64 {
        let (minute, rate) = (minute as u64, self.rate);
        rate * (minute + 1) / 1440 - rate * minute / 1440
    }

    /// The questions of every minute of the day that holds them.
    pub fn questions(&self) -> u64 {
        (self.first_minute..self.first_minute + self.minutes)
            .map(|minute| self.in_minute(minute))
            .sum()
    }

    /// The planted row that the question `at` of the `count` of the minute `minute` is, if it is
    /// one. A window of 20 minutes or more holds every one of them, and a minute of 3 questions.
    fn planted(&self, minute: u32, at: u64, count: u64) -> Option<Planted> {
        let (from, minutes) = (minute.checked_sub(self.first_minute)?, self.minutes);
        match at {
            0 if from.is_multiple_of(15) => Some(Planted::Client),
            _ if count < 3 => None,
            1 if from == minutes / 2 => Some(Planted::OneName),
            1 if from == minutes * 3 / 4 => Some(Planted::Slowest),
            2 => (0..RARE_NAMES)
                .find(|k| from == (2 * k + 1) * minutes / (2 * RARE_NAMES))
                .map(Planted::Rare),
            _ => None,
        }
    }
}

#[allow(
    dead_code,
    reason = "the benches of the reads use them, and the bench of the life does not"
)]
impl Day {
    /// The window of the day that starts at `start`: the start of its first minute that holds
    /// questions, and the end of its last.
    pub const fn window(&self, start: i64) -> (i64, i64) {
        let first = start + self.first_minute as i64 * MINUTE;
        (first, first + self.minutes as i64 * MINUTE)
    }

    /// The hour of the day that holds the middle minute of the window, from 0.
    pub const fn middle_hour(&self) -> usize {
        ((self.first_minute + self.minutes / 2) / 60) as usize
    }
}

/// The client of the planted rows that ask once each 15 minutes of the day, from its first.
pub const RARE_CLIENT: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);

/// The name that one planted row asks, in the middle minute of the day, and no other row.
pub const ONE_NAME: &str = "only.zqx-once.example";

/// The part that the names of [`RARE_NAMES`] planted rows hold, and no other name.
pub const RARE_PART: &str = "zqx-rare";

/// The zone of the names of the planted part: each of them is under it, and no name of the mix.
pub const RARE_ZONE: &str = "zqx-rare.example";

/// The planted rows whose names hold [`RARE_PART`], each name its own, spread over the day.
pub const RARE_NAMES: u32 = 10;

/// The time that the planted row of the minute at three quarters of the day took: slower than
/// any question of the mix, which takes 420 ms at most.
pub const SLOWEST_US: u64 = 5_000_000;

/// A planted row of the reads: a question of the mix that a day of [`Questions::planted`] changes,
/// and always keeps as a row. So the day holds exactly its questions still.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Planted {
    /// The first question of every 15th minute asks from [`RARE_CLIENT`].
    Client,
    /// The second question of the middle minute asks [`ONE_NAME`].
    OneName,
    /// The third question of the minute at `(2k + 1) / 20` of the day asks the name `k` of the
    /// part [`RARE_PART`].
    Rare(u32),
    /// The second question of the minute at three quarters of the day took [`SLOWEST_US`].
    Slowest,
}

impl Planted {
    /// The name of the planted row `k` of the part.
    pub fn rare_name(k: u32) -> String {
        format!("n{k}.{RARE_ZONE}")
    }

    fn apply(self, facts: &mut QueryFacts<'static>) {
        match self {
            Self::Client => {
                facts.client = Some(IpAddr::V4(RARE_CLIENT));
                facts.client_name = None;
            }
            Self::OneName => facts.name = Some(testing::name(ONE_NAME)),
            Self::Rare(k) => facts.name = Some(testing::name(&Self::rare_name(k))),
            Self::Slowest => facts.elapsed = Duration::from_micros(SLOWEST_US),
        }
    }
}

/// The slowest rows that a tally keeps.
pub const SLOW_ROWS: usize = 100;

/// What the checks of the reads need of a day where every question is a row: the index of each
/// planted row, the questions and the blocked ones of each name over the day and over its middle
/// hour, the blocked questions of each hour, the bands of the time taken, and the slowest rows.
/// The index of a row counts the rows of the day from 0, so its id is the first id plus it. The
/// names hold about 42,400 keys at most, a few MiB.
#[allow(
    dead_code,
    reason = "the benches of the reads read it, and the bench of the life does not"
)]
#[derive(Debug)]
pub struct Tally {
    pub rows: u64,
    pub client: Vec<u64>,
    pub one_name: Vec<u64>,
    pub rare: Vec<u64>,
    pub slowest: Vec<u64>,
    pub names: HashMap<String, (u64, u64)>,
    pub middle_hour: usize,
    pub middle: HashMap<String, (u64, u64)>,
    pub blocked: [u64; 24],
    pub bands: [u64; BANDS],
    /// The time taken, the time and the index of the slowest rows, at most [`SLOW_ROWS`].
    pub slow: BTreeSet<(u64, i64, u64)>,
}

impl Tally {
    /// An empty tally of a day whose middle hour is `middle_hour`.
    fn new(middle_hour: usize) -> Self {
        Self {
            rows: 0,
            client: Vec::new(),
            one_name: Vec::new(),
            rare: Vec::new(),
            slowest: Vec::new(),
            names: HashMap::new(),
            middle_hour,
            middle: HashMap::new(),
            blocked: [0; 24],
            bands: [0; BANDS],
            slow: BTreeSet::new(),
        }
    }

    /// Count the question `facts` of the hour `hour`, which is a row where `kept` is some, and
    /// then a planted one where it holds one.
    fn add(&mut self, facts: &QueryFacts<'_>, hour: usize, kept: Option<Option<Planted>>) {
        let blocked = u64::from(facts.source == Source::Blocked);
        if let Some(name) = &facts.name {
            let key = name.to_string();
            if hour == self.middle_hour {
                let middle = self.middle.entry(key.clone()).or_default();
                *middle = (middle.0 + 1, middle.1 + blocked);
            }
            let day = self.names.entry(key).or_default();
            *day = (day.0 + 1, day.1 + blocked);
        }
        self.blocked[hour] += blocked;
        let micros = u64::try_from(facts.elapsed.as_micros()).unwrap_or(u64::MAX);
        self.bands[band_of(i64::try_from(micros).unwrap_or(i64::MAX))] += 1;
        let Some(planted) = kept else {
            return;
        };
        let index = self.rows;
        self.rows += 1;
        match planted {
            Some(Planted::Client) => self.client.push(index),
            Some(Planted::OneName) => self.one_name.push(index),
            Some(Planted::Rare(_)) => self.rare.push(index),
            Some(Planted::Slowest) => self.slowest.push(index),
            None => {}
        }
        self.slow.insert((micros, facts.at.value(), index));
        if self.slow.len() > SLOW_ROWS {
            self.slow.pop_first();
        }
    }
}

/// One question of a minute, as the query path hands it over.
#[expect(
    clippy::large_enum_variant,
    reason = "nearly every item of a day of rows is a row, as in the queue of the flow"
)]
pub enum Item {
    Row(QueryRow),
    Count(QueryCount),
}

/// What the run must hold, from the plan of the day alone: the questions and the rows of each hour,
/// and the rows of each minute, in the order of the minutes.
#[derive(Debug, Default, Clone)]
pub struct Model {
    pub questions: [u64; 24],
    pub rows: [u64; 24],
    pub minute_rows: Vec<u64>,
}

impl Model {
    pub fn total_rows(&self) -> u64 {
        self.rows.iter().sum()
    }

    pub fn total_questions(&self) -> u64 {
        self.questions.iter().sum()
    }
}

/// The questions of a day, a minute at a time. The first question of the day, at its first
/// moment, is always a row: the probe that gives the first id. The last question of each minute
/// is a row too, so a driver that sees it knows that the intake took the whole minute.
pub struct Questions {
    mix: Mix,
    day: Day,
    /// The index of the next question in the day, from 0.
    index: u64,
    pub model: Model,
    /// The most items made and not yet fed, by [`FED`].
    most_ahead: u64,
    /// Whether the day holds the planted rows of the reads.
    plant: bool,
    /// What the checks of the reads need, where the day keeps it.
    pub tally: Option<Box<Tally>>,
}

/// The items that the driver of the process fed to the queue: what a bench made and holds is the
/// items that it made less these.
pub static FED: AtomicU64 = AtomicU64::new(0);

impl Questions {
    pub fn new(day: Day) -> Self {
        Self {
            mix: Mix::new(),
            day,
            index: 0,
            model: Model {
                minute_rows: Vec::with_capacity(day.minutes as usize),
                ..Model::default()
            },
            most_ahead: 0,
            plant: false,
            tally: None,
        }
    }

    /// The questions of `day` with the planted rows of the reads in it.
    #[allow(
        dead_code,
        reason = "the benches of the reads plant rows, and the bench of the life does not"
    )]
    pub fn planted(day: Day) -> Self {
        Self {
            plant: true,
            ..Self::new(day)
        }
    }

    /// These questions, with the tally of the checks of the reads kept as they go.
    #[allow(
        dead_code,
        reason = "the benches of the reads keep a tally, and the bench of the life does not"
    )]
    pub fn tallied(self) -> Self {
        let middle_hour = self.day.middle_hour();
        Self {
            tally: Some(Box::new(Tally::new(middle_hour))),
            ..self
        }
    }

    /// The items of the minute `minute` of the day that starts at `start`, their times spread
    /// over the minute, all at once.
    pub fn minute(&mut self, start: i64, minute: u32) -> Vec<Item> {
        self.minute_items(start, minute).collect()
    }

    /// The items of [`Questions::minute`], each made as it is taken, with the model counted as
    /// they go. So a driver that takes them one at a time holds no minute of items.
    pub fn minute_items(&mut self, start: i64, minute: u32) -> impl Iterator<Item = Item> + '_ {
        let count = self.day.in_minute(minute);
        let base = start + i64::from(minute) * MINUTE;
        self.model.minute_rows.push(0);
        (0..count).map(move |at| self.item(base, minute, at, count))
    }

    /// The question `at` of the `count` of the minute `minute`, which starts at `base`.
    #[expect(
        clippy::cast_possible_wrap,
        reason = "a minute holds far fewer than 2^63"
    )]
    fn item(&mut self, base: i64, minute: u32, at: u64, count: u64) -> Item {
        let hour = (minute / 60) as usize;
        let mut facts = self
            .mix
            .question(base + (at as i64) * MINUTE / count as i64);
        let planted = self
            .plant
            .then(|| self.day.planted(minute, at, count))
            .flatten();
        if let Some(planted) = planted {
            planted.apply(&mut facts);
        }
        let one_in = u64::from(self.day.one_in);
        let kept = one_in == 1
            || self.index.is_multiple_of(one_in)
            || at + 1 == count
            || planted.is_some();
        if let Some(tally) = &mut self.tally {
            tally.add(&facts, hour, kept.then_some(planted));
        }
        self.index += 1;
        self.model.questions[hour] += 1;
        let ahead = self.index.saturating_sub(FED.load(Ordering::Relaxed));
        self.most_ahead = self.most_ahead.max(ahead);
        match kept {
            true => {
                self.model.rows[hour] += 1;
                if let Some(rows) = self.model.minute_rows.last_mut() {
                    *rows += 1;
                }
                let row = QueryRow::new(facts, Privacy::STORE_ALL);
                Item::Row(match one_in {
                    1 => row,
                    _ => row.kept_one_in(OneIn::of(self.day.one_in)),
                })
            }
            false => Item::Count(QueryCount::new(&facts, Privacy::STORE_ALL)),
        }
    }

    /// The most items that the questions made before a driver fed them, in a process whose driver
    /// counts each item that it feeds in [`FED`].
    pub const fn most_ahead(&self) -> u64 {
        self.most_ahead
    }
}

/// The worst row of the memory: each column at the longest that a row takes, and the name, the
/// client and its name, and the time taken of each `key` its own, below 2^20 keys.
#[expect(clippy::cast_possible_truncation, reason = "a code below 64")]
pub fn worst(at: i64, key: u32) -> QueryRow {
    let mut facts = testing::facts(at, 1, 3, Source::Blocked);
    facts.name = Some(testing::longest_name(key));
    facts.client = Some(IpAddr::V6(Ipv6Addr::from(
        0xfd00_u128 << 112 | u128::from(key),
    )));
    facts.client_name = Some(testing::client(&format!(
        "{key:0>width$}",
        width = ClientName::MAX
    )));
    let group = testing::group(&"g".repeat(GroupName::MAX));
    facts.client_group = Some(group.clone());
    facts.via = Some(IpAddr::V6(Ipv6Addr::from(u128::MAX)));
    facts.elapsed = Duration::from_micros(u64::from(key));
    facts.upstream = Some(testing::longest_upstream());
    facts.dnssec = Some(testing::dnssec("indeterminate"));
    facts.block_group = Some(group);
    facts.block_origin = Some(BlockOrigin::Source);
    facts.block_list = Some("l".repeat(query_log::MAX_ROW_TEXT));
    facts.block_rule = Some("r".repeat(query_log::MAX_RULE_TEXT));
    facts.block_name = Some("n".repeat(query_log::MAX_NAME_TEXT));
    facts.chain = Some("c".repeat(query_log::MAX_CHAIN_TEXT));
    facts.extended_errors = Some(testing::codes(
        (0..query_log::MAX_ROW_CODES)
            .map(|code| code as u16)
            .collect(),
    ));
    facts.path = Some("p".repeat(query_log::MAX_PATH_TEXT));
    facts.transport = Some(Transport::Https);
    QueryRow::new(facts, Privacy::STORE_ALL)
}
