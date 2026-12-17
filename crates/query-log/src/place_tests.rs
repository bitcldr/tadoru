//! The place of the telemetry store: the words of its settings and of `telemetry.place`, and the id
//! of a store. The values of the settings and the bound of a store in memory are tested where they
//! live, in `tadoru-core`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::{Place, Retention, Root, Storage, StoreId};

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

/// The values of the settings that this crate names, at the root and in `place`, are the types of
/// `tadoru-core`, so `config` and the store read one type. Break: a `struct Room` of its own in
/// `place.rs` in place of the re-export, and this does not compile.
#[test]
fn the_values_of_the_query_log_are_the_values_of_core() {
    use tadoru_core::query_log_settings as core;

    fn same(
        storage: core::Storage,
        room: core::Room,
        retention: core::Retention,
        unfit: Option<core::Unfit>,
    ) -> (
        crate::place::Storage,
        crate::place::Room,
        crate::Retention,
        Option<crate::place::Unfit>,
    ) {
        (storage, room, retention, unfit)
    }
    let (storage, room, retention, unfit): (
        crate::Storage,
        crate::Room,
        crate::Retention,
        Option<crate::Unfit>,
    ) = same(
        core::Storage::Memory,
        core::Room::DEFAULT,
        core::Retention::default(),
        None,
    );
    assert_eq!(storage, Storage::Memory);
    assert_eq!(room.mib(), 256);
    assert_eq!(retention, Retention::default());
    assert_eq!(unfit, None);
}
