//! The walk of an alias chain with the suffixes of the forwards.

use super::*;

/// With the suffixes of the forwards, a target at or below one is the last name read, inside
/// the zone asked too, as a target outside it is. So two aliases at that name, or data beside
/// its alias, are not read, and a fault before the cut still is. With no suffix the same reply
/// is crowded. Break: leave the suffixes out of the end of the walk in `AliasWalk::walk`.
#[test]
fn a_walk_stops_at_the_name_of_a_forward() {
    let zone = name("example.com");
    let forwarded = [name("fw.example.com")];
    let walk_in = |answers: &[Record<'static>], forwarded: &[Name<'static>]| {
        let asked = name("www.example.com");
        let asked = Asked {
            name: &asked,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        };
        AliasWalk::in_zone_with_forwarded(answers, asked, forwarded)
    };
    let past = [
        cname("www.example.com", "x.fw.example.com"),
        cname("x.fw.example.com", "y.example.com"),
        cname("x.fw.example.com", "z.example.com"),
        a("x.fw.example.com"),
    ];
    let walk = walk_in(&past, &forwarded);
    assert_eq!(
        (walk.end, walk.targets),
        (WalkEnd::Ended, targets(&["x.fw.example.com"]))
    );
    assert_ne!(walk_in(&past, &[]).end, WalkEnd::Ended, "the control");
    let before = [
        cname("www.example.com", "x.fw.example.com"),
        a("www.example.com"),
    ];
    assert_eq!(walk_in(&before, &forwarded).end, WalkEnd::Crowded);
}
