use super::*;

const HALF: u32 = 1 << 31;

/// The edges of "ahead of an arc" for one serial W, by hand, across the wrap of 0: W itself is not
/// ahead, W + 1 and W + 2^31 - 1 are, W + 2^31 has no order, W - 1 is behind. The control: the same
/// edges from `Serial::is_ahead_of`.
#[test]
fn ahead_of_one_serial_is_ahead_of_it() {
    for w in [0, 1, 7, HALF - 1, HALF, u32::MAX - 1, u32::MAX] {
        let arc = OldSerials::one(Serial::new(w));
        assert!(!arc.is_behind(Serial::new(w)), "{w}");
        assert!(arc.is_behind(Serial::new(w.wrapping_add(1))), "{w}");
        assert!(arc.is_behind(Serial::new(w.wrapping_add(HALF - 1))), "{w}");
        assert!(
            !arc.is_behind(Serial::new(w.wrapping_add(HALF))),
            "{w}: no order at 2^31"
        );
        assert!(!arc.is_behind(Serial::new(w.wrapping_sub(1))), "{w}");
        for step in [1, 2, HALF - 1, HALF, HALF + 1, u32::MAX] {
            let z = w.wrapping_add(step);
            assert_eq!(
                arc.is_behind(Serial::new(z)),
                Serial::new(z).is_ahead_of(Serial::new(w)),
                "{w} {z}"
            );
        }
    }
}

/// An arc of 2^31 - 2 steps has one serial ahead of it, its last plus one, an arc of 2^31 - 1 or
/// 2^31 steps none, and every serial none. The control: an arc of 2^31 - 3 steps has two.
#[test]
fn a_long_arc_has_no_serial_ahead_of_it() {
    for first in [0, 5, HALF + 9, u32::MAX] {
        let arc =
            |span: u32| OldSerials::new(Serial::new(first), Serial::new(first.wrapping_add(span)));
        let one = arc(HALF - 2);
        assert!(one.is_passable());
        assert_eq!(
            one.ahead(),
            Some(OldSerials::one(Serial::new(first.wrapping_add(HALF - 1))))
        );
        assert!(one.is_behind(Serial::new(first.wrapping_add(HALF - 1))));
        assert!(!one.is_behind(Serial::new(first.wrapping_add(HALF))));
        assert!(!one.is_behind(Serial::new(first.wrapping_add(HALF - 2))));
        let two = arc(HALF - 3);
        assert_eq!(two.ahead().map(|ahead| ahead.span()), Some(1));
        for span in [HALF - 1, HALF, HALF + 1, u32::MAX - 1] {
            let long = arc(span);
            assert!(!long.is_passable(), "{span}");
            assert_eq!(long.ahead(), None, "{span}");
            for step in [1, 2, 5, HALF - 1, HALF, u32::MAX] {
                assert!(!long.is_behind(long.last().plus(step)), "{span} {step}");
            }
        }
    }
    assert!(OldSerials::EVERY.is_every());
    assert!(!OldSerials::EVERY.is_passable());
    // Both ends of the whole circle, 1 and 0, lie behind 5; the span keeps it from passing.
    assert!(
        Serial::new(5).is_ahead_of(Serial::new(0)) && Serial::new(5).is_ahead_of(Serial::new(1))
    );
    assert!(!OldSerials::EVERY.is_behind(Serial::new(5)));
    assert_eq!(
        OldSerials::new(Serial::new(9), Serial::new(8)),
        OldSerials::EVERY
    );
    for serial in [0, 1, HALF, u32::MAX] {
        assert!(OldSerials::EVERY.holds(Serial::new(serial)));
    }
}

/// For each arc of up to 300 steps around the edges, a serial is ahead of the arc exactly where it
/// is ahead of every serial of it, each serial checked. So the two ends stand for the arc.
#[test]
fn ahead_of_both_ends_is_ahead_of_every_serial() {
    for first in [0, 1, HALF - 150, HALF, u32::MAX - 100] {
        for span in [0, 1, 2, 150, 300] {
            let arc = OldSerials::new(Serial::new(first), Serial::new(first.wrapping_add(span)));
            let near = [
                arc.last(),
                arc.first(),
                arc.first().plus(HALF),
                arc.last().plus(HALF),
            ];
            for base in near {
                for step in 0..=(span + 4) {
                    for z in [base.plus(step), base.minus(step), base.plus(step).minus(2)] {
                        let every =
                            (0..=span).all(|s| z.is_ahead_of(Serial::new(first.wrapping_add(s))));
                        assert_eq!(arc.is_behind(z), every, "{first} {span} {z}");
                    }
                }
            }
        }
    }
}

/// The shortest arc that holds two arcs, by hand: two arcs apart, an arc across 0, one inside the
/// other, two that overlap, and two that cover the circle. The control of the order: the arc the
/// other way round, which also holds both, is longer and not taken.
#[test]
fn the_shortest_arc_holds_both() {
    let arc = OldSerials::new;
    assert_eq!(
        arc(Serial::new(10), Serial::new(20)).with(arc(Serial::new(30), Serial::new(40))),
        arc(Serial::new(10), Serial::new(40))
    );
    assert_eq!(
        arc(Serial::new(30), Serial::new(40)).with(arc(Serial::new(10), Serial::new(20))),
        arc(Serial::new(10), Serial::new(40))
    );
    assert_ne!(
        arc(Serial::new(10), Serial::new(20)).with(arc(Serial::new(30), Serial::new(40))),
        arc(Serial::new(30), Serial::new(20)),
        "the longer way round"
    );
    assert_eq!(
        arc(Serial::new(u32::MAX - 5), Serial::new(3)).with(arc(Serial::new(10), Serial::new(12))),
        arc(Serial::new(u32::MAX - 5), Serial::new(12))
    );
    assert_eq!(
        arc(Serial::new(10), Serial::new(12)).with(arc(Serial::new(u32::MAX - 5), Serial::new(3))),
        arc(Serial::new(u32::MAX - 5), Serial::new(12))
    );
    assert_eq!(
        arc(Serial::new(10), Serial::new(100)).with(arc(Serial::new(20), Serial::new(30))),
        arc(Serial::new(10), Serial::new(100))
    );
    assert_eq!(
        arc(Serial::new(20), Serial::new(30)).with(arc(Serial::new(10), Serial::new(100))),
        arc(Serial::new(10), Serial::new(100))
    );
    assert_eq!(
        arc(Serial::new(10), Serial::new(50)).with(arc(Serial::new(40), Serial::new(90))),
        arc(Serial::new(10), Serial::new(90))
    );
    assert_eq!(
        OldSerials::one(Serial::new(7)).with(OldSerials::one(Serial::new(7))),
        OldSerials::one(Serial::new(7))
    );
    assert_eq!(
        arc(Serial::new(0), Serial::new(200)).with(arc(Serial::new(150), Serial::new(50))),
        OldSerials::EVERY
    );
    assert_eq!(
        arc(Serial::new(0), Serial::new(10)).with(OldSerials::EVERY),
        OldSerials::EVERY
    );
    assert_eq!(
        OldSerials::EVERY.with(arc(Serial::new(0), Serial::new(10))),
        OldSerials::EVERY
    );
    // Two arcs at the two halves of the circle: the shortest arc of both is nearly all of it.
    let far =
        arc(Serial::new(0), Serial::new(10)).with(arc(Serial::new(HALF), Serial::new(HALF + 10)));
    assert!(
        far.holds(Serial::new(0))
            && far.holds(Serial::new(10))
            && far.holds(Serial::new(HALF))
            && far.holds(Serial::new(HALF + 10))
    );
    assert_eq!(far.span(), HALF + 10);
}

/// A small generator of a fixed seed, so the sweep is the same at each run.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }

    /// A span, short more often than not, so the arcs meet.
    fn span(&mut self) -> u32 {
        match self.next() % 4 {
            0 => self.next() % 64,
            1 => self.next() % 100_000,
            2 => HALF - 3 + self.next() % 6,
            _ => self.next(),
        }
    }
}

/// 64 serials of `arc`, its two ends among them.
fn samples(arc: OldSerials, random: &mut Xorshift) -> Vec<Serial> {
    let mut serials = vec![arc.first(), arc.last()];
    serials.extend((0..62).map(|_| {
        arc.first()
            .plus(random.next() % arc.span().saturating_add(1).max(1))
    }));
    serials
}

/// A sweep of 100,000 cases from a fixed seed. The shortest arc of two holds 64 serials of each,
/// and is no longer than either way round that holds both. A serial ahead of an arc is ahead of 64
/// serials of it, and lies off it.
#[test]
fn a_sweep_holds_the_rules_of_the_arcs() {
    let mut random = Xorshift(0x9e37_79b9_7f4a_7c15);
    for _ in 0..100_000 {
        let a = {
            let first = random.next();
            OldSerials::new(
                Serial::new(first),
                Serial::new(first.wrapping_add(random.span())),
            )
        };
        let b = {
            let first = if random.next().is_multiple_of(2) {
                a.first().plus(random.next() % 1_000)
            } else {
                Serial::new(random.next())
            };
            OldSerials::new(first, first.plus(random.span()))
        };
        let both = a.with(b);
        for serial in samples(a, &mut random)
            .into_iter()
            .chain(samples(b, &mut random))
        {
            assert!(both.holds(serial), "{a:?} {b:?} {both:?} {serial}");
        }
        for other in [
            OldSerials::new(a.first(), b.last()),
            OldSerials::new(b.first(), a.last()),
        ] {
            if other.holds(a.first())
                && other.contains(&a)
                && other.contains(&b)
                && !other.is_every()
            {
                assert!(
                    both.span() <= other.span(),
                    "{a:?} {b:?} {both:?} {other:?}"
                );
            }
        }
        let z = match random.next() % 3 {
            0 => a.last().plus(random.next() % 8),
            1 => a.first().plus(HALF).minus(random.next() % 8),
            _ => Serial::new(random.next()),
        };
        if a.is_behind(z) {
            assert!(!a.holds(z), "{a:?} {z}");
            for serial in samples(a, &mut random) {
                assert!(z.is_ahead_of(serial), "{a:?} {z} {serial}");
            }
        }
    }
}

/// The text of an arc names one serial, a range, or every serial.
#[test]
fn an_arc_reads_as_text() {
    assert_eq!(OldSerials::one(Serial::new(7)).to_string(), "7");
    assert_eq!(
        OldSerials::new(Serial::new(100), Serial::new(200)).to_string(),
        "100..200"
    );
    assert_eq!(OldSerials::EVERY.to_string(), "every serial");
}
