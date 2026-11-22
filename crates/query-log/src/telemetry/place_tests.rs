//! The place of the telemetry store and the bound of its data in memory (task 14 of
//! `11-console-parity/04-logs-and-stats.md`). The figures are worked by hand: a MiB of room gives
//! 786,432 octets of data and a share of 196,608 octets for the counts, at 61,440 octets a day.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;

use super::{Place, Retention, Room, Root, Storage, StoreId};

const DAY: u64 = 24 * 60 * 60;

/// The default `retention_mib` of 512, with `days` of counts.
fn retention(days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * DAY),
        max_bytes: 512 * 1024 * 1024,
        stats_max_age: Duration::from_secs(days * DAY),
    }
}

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

/// In memory the bound is the smaller of `retention_mib` and three quarters of the room. On the
/// disk it is `retention_mib`, whatever the room. Break: `max` for `min`, or the quarter left out.
#[test]
fn the_bound_in_memory_is_the_smaller_of_retention_mib_and_three_quarters_of_the_room() {
    for (mib, max_bytes) in [
        (64, 50_331_648),
        (682, 536_346_624),
        (683, 536_870_912),
        (4096, 536_870_912),
    ] {
        let at = retention(30).at(Storage::Memory, room(mib)).unwrap();
        assert_eq!(at.max_bytes, max_bytes, "at {mib} MiB");
        assert_eq!(at.max_age, Duration::from_secs(30 * DAY), "at {mib} MiB");
        assert_eq!(
            at.stats_max_age,
            Duration::from_secs(30 * DAY),
            "at {mib} MiB"
        );
    }
    // The control: on the disk nothing changes, and the counts of 1826 days are not judged here.
    assert_eq!(
        retention(1826).at(Storage::Disk, room(64)),
        Ok(retention(1826))
    );
    assert_eq!(
        retention(30).at(Storage::Disk, room(64)).unwrap().max_bytes,
        536_870_912
    );
}

/// At 64 MiB the share is 12,582,912 octets: 204 days (12,533,760) fit, and 205 (12,595,200) do
/// not. Break: skip the bound of the room.
#[test]
fn at_64_mib_204_days_fit_and_205_do_not() {
    let fits = retention(204).at(Storage::Memory, room(64)).unwrap();
    assert_eq!(fits.max_bytes, 50_331_648);
    let unfit = retention(205).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days(), 205);
    assert_eq!(unfit.room(), room(64));
    assert_eq!(unfit.days_that_fit(), 204);
    assert_eq!(unfit.room_needed_mib(), 65);
}

/// At 80 MiB the data takes 60 MiB and the share 15 MiB, which 256 days fill to the octet: 256 days
/// fit, and 257 do not. Break: `<` for `<=` in `counts_fit`.
#[test]
fn counts_that_fill_the_share_exactly_fit() {
    let fits = retention(256).at(Storage::Memory, room(80)).unwrap();
    assert_eq!(fits.max_bytes, 62_914_560);
    let unfit = retention(257).at(Storage::Memory, room(80)).unwrap_err();
    assert_eq!(unfit.days_that_fit(), 256);
    assert_eq!(unfit.room_needed_mib(), 81);
}

/// The default of 1826 days needs 571 MiB: the share of 570 MiB is 112,066,560 octets, and the
/// counts take 112,189,440. Break: round the room needed down.
#[test]
fn the_default_1826_days_need_571_mib() {
    let unfit = retention(1826).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days_that_fit(), 204);
    assert_eq!(unfit.room_needed_mib(), 571);
    assert!(retention(1826).at(Storage::Memory, room(571)).is_ok());
    let short = retention(1826).at(Storage::Memory, room(570)).unwrap_err();
    assert_eq!(short.days_that_fit(), 1824);
    assert_eq!(short.room_needed_mib(), 571);
}

/// A part of a day counts as a day, to the nanosecond, in the bytes of the counts and in the days
/// of the reason. Before task 14 the nanoseconds were dropped. Break: read `as_secs` alone.
#[test]
fn one_nanosecond_past_a_day_counts_a_day_more() {
    let nanosecond = Duration::from_nanos(1);
    let with = |age: Duration| Retention {
        stats_max_age: age,
        ..retention(0)
    };
    assert_eq!(with(Duration::ZERO).counts_bytes(), 0);
    assert_eq!(
        with(Duration::from_secs(DAY) - nanosecond).counts_bytes(),
        61_440
    );
    assert_eq!(with(Duration::from_secs(DAY)).counts_bytes(), 61_440);
    assert_eq!(
        with(Duration::from_secs(DAY) + nanosecond).counts_bytes(),
        122_880
    );
    assert_eq!(with(Duration::from_secs(DAY + 1)).stats_days(), 2);

    let past = |days: u64| with(Duration::from_secs(days * DAY) + nanosecond);
    assert!(retention(204).at(Storage::Memory, room(64)).is_ok());
    let unfit = past(204).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days(), 205);
    assert!(retention(256).at(Storage::Memory, room(80)).is_ok());
    assert_eq!(
        past(256).at(Storage::Memory, room(80)).unwrap_err().days(),
        257
    );
}

/// The room needed of the longest age is not cut short by a product that saturates: the days round
/// up to 213,503,982,334,602, and 5/16 of them, rounded up, is 66,719,994,479,564 MiB. Break: work
/// in `u64` with a saturating product.
#[test]
fn the_room_needed_of_the_longest_age_is_exact() {
    let longest = Retention {
        stats_max_age: Duration::from_secs(u64::MAX),
        ..retention(0)
    };
    let unfit = longest.at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days(), 213_503_982_334_602);
    assert_eq!(unfit.days_that_fit(), 204);
    assert_eq!(unfit.room_needed_mib(), 66_719_994_479_564);
}

/// The reason names the days, the room, the days that fit and the room that the days need. Break:
/// swap two of them in the format.
#[test]
fn unfit_says_the_days_that_fit_and_the_room_needed() {
    let unfit = retention(1826).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(
        unfit.to_string(),
        "1826 days of hourly counts do not fit a store in memory of 64 MiB: its data takes three \
         quarters of the room, and the counts a quarter of that, at 60 KiB a day. 204 days fit, \
         and 1826 days need 571 MiB"
    );
}

/// The two numbers of a refusal are tight, for every room and every day of the range of the setting: the days that
/// fit are taken and one more is not, and the room needed is taken and one MiB less is not. A
/// larger room never takes fewer days. The `retention_mib` is the largest, 65536, so the room
/// alone bounds the data, as it does where `server.toml` holds the counts in `retention_mib`. The
/// equality at the edge has its own test above too.
#[test]
fn the_days_that_fit_and_the_room_needed_are_tight() {
    let at = |days: u64, mib: u32| {
        Retention {
            max_bytes: 65_536 * 1024 * 1024,
            ..retention(days)
        }
        .at(Storage::Memory, room(mib))
    };
    for mib in Room::LEAST..=Room::MOST {
        for days in 30..=3650 {
            match at(days, mib) {
                Ok(_) => {
                    if mib < Room::MOST {
                        assert!(at(days, mib + 1).is_ok(), "{days} days at {mib} MiB");
                    }
                }
                Err(unfit) => {
                    let fit = unfit.days_that_fit();
                    assert!(at(fit, mib).is_ok(), "{fit} days at {mib} MiB");
                    assert!(at(fit + 1, mib).is_err(), "{} days at {mib} MiB", fit + 1);
                    let needed = u32::try_from(unfit.room_needed_mib()).unwrap();
                    assert!(at(days, needed).is_ok(), "{days} days at {needed} MiB");
                    if needed > Room::LEAST {
                        assert!(at(days, needed - 1).is_err(), "{days} days below {needed}");
                    }
                }
            }
        }
    }
}

/// `telemetry_memory_mib` takes 16 to 4096 MiB.
#[test]
fn room_takes_16_to_4096_mib() {
    assert_eq!(Room::new(0), None);
    assert_eq!(Room::new(15), None);
    assert_eq!(Room::new(16).map(Room::mib), Some(16));
    assert_eq!(Room::new(4096).map(Room::mib), Some(4096));
    assert_eq!(Room::new(4097), None);
    assert_eq!(room(16).bytes(), 16_777_216);
    assert_eq!(room(16).data_bytes(), 12_582_912);
    assert_eq!(Room::default(), room(64));
}

/// The words of the setting and of the file, in lowercase alone, and the root of each storage.
#[test]
fn the_words_read_in_lowercase_alone() {
    assert_eq!(Storage::from_word("disk"), Some(Storage::Disk));
    assert_eq!(Storage::from_word("memory"), Some(Storage::Memory));
    for word in ["Disk", "MEMORY", "ram", "", "memory ", "state"] {
        assert_eq!(Storage::from_word(word), None, "{word:?}");
    }
    assert_eq!(Root::from_word("state"), Some(Root::State));
    assert_eq!(Root::from_word("runtime"), Some(Root::Runtime));
    for word in ["State", "run", "", "disk"] {
        assert_eq!(Root::from_word(word), None, "{word:?}");
    }
    assert_eq!(
        (Storage::Disk.word(), Storage::Memory.word()),
        ("disk", "memory")
    );
    assert_eq!(
        (Root::State.word(), Root::Runtime.word()),
        ("state", "runtime")
    );
    assert_eq!(Root::of(Storage::Disk), Root::State);
    assert_eq!(Root::of(Storage::Memory), Root::Runtime);
}

const ID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x10, 0x20, 0x30, 0xfe, 0xdc, 0xba, 0x98,
];

/// The text of an id is 32 lowercase hexadecimal digits, and nothing else reads. Break: accept
/// uppercase, or read a sign as `from_str_radix` does.
#[test]
fn store_id_text_is_32_lowercase_hex_digits() {
    let text = "0123456789abcdef00102030fedcba98";
    assert_eq!(StoreId::from_bytes(ID).to_string(), text);
    assert_eq!(text.parse::<StoreId>().map(StoreId::to_bytes), Ok(ID));
    for bad in [
        "",
        "0123456789abcdef00102030fedcba9",
        "0123456789abcdef00102030fedcba980",
        "0123456789ABCDEF00102030fedcba98",
        "0123456789abcdef00102030fedcba9g",
        "0123456789abcdef00102030fedcba9 ",
        "+123456789abcdef00102030fedcba98",
        "0123456789abcdef00102030fedcba\u{e9}",
    ] {
        assert!(bad.parse::<StoreId>().is_err(), "{bad:?}");
    }
}

/// A small generator, seeded so a failure repeats.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// Every id reads back from its text, and a text of 32 characters drawn from digits, letters past
/// `f`, uppercase, signs and spaces reads where every character is a lowercase digit alone, and
/// then writes the same text.
#[test]
fn store_id_text_round_trips_and_reads_only_its_own_form() {
    let mut seeded = Seeded(0x9e37_79b9_7f4a_7c15);
    for _ in 0..10_000 {
        let mut bytes = [0; 16];
        for byte in &mut bytes {
            *byte = seeded.next().to_le_bytes()[0];
        }
        let id = StoreId::from_bytes(bytes);
        assert_eq!(id.to_string().parse::<StoreId>(), Ok(id));
    }
    let alphabet = b"0123456789abcdef0123456789abcdefABCDEFgz+- ";
    for _ in 0..10_000 {
        let text: String = (0..32)
            .map(|_| {
                let at = usize::try_from(seeded.next() % alphabet.len() as u64).unwrap();
                char::from(alphabet[at])
            })
            .collect();
        let lowercase_digits = text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        match text.parse::<StoreId>() {
            Ok(id) => {
                assert!(lowercase_digits, "{text:?} read");
                assert_eq!(id.to_string(), text);
            }
            Err(_) => assert!(!lowercase_digits, "{text:?} refused"),
        }
    }
}

/// The store of the state root is in the state root itself, and that of the runtime root in a
/// directory of its own id. Break: leave out the prefix `telemetry-`.
#[test]
fn a_place_in_the_runtime_root_has_a_directory_of_its_id() {
    let state = Path::new("/var/lib/tadoru");
    let runtime = Path::new("/run/tadoru");
    let id = StoreId::from_bytes(ID);
    assert_eq!(
        Place::new(Root::State, id).directory(state, runtime),
        Path::new("/var/lib/tadoru")
    );
    let place = Place::new(Root::Runtime, id);
    assert_eq!(
        place.directory(state, runtime),
        Path::new("/run/tadoru/telemetry-0123456789abcdef00102030fedcba98")
    );
    assert_eq!((place.root(), place.id()), (Root::Runtime, id));
}
