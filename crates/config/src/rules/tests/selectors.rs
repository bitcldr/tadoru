//! The bound of the selectors of a client, beside the other tests of the rules.

use super::*;

/// The bound of selectors is across the three lists of a client: each list under it and the
/// sum over it is refused for `client`, and the sum at it passes.
#[test]
fn the_selectors_of_a_client_are_counted_together() {
    let client = |each: [usize; 3]| {
        let lines: String = ["addresses", "subnets", "arrived_on"]
            .iter()
            .zip(each)
            .map(|(setting, count)| {
                let entries: Vec<String> = (0..count).map(|at| entry(setting, at)).collect();
                format!("{setting} = [{}]\n", entries.join(", "))
            })
            .collect();
        Table::Client.file(&lines)
    };
    let most = crate::clients::MAX_SELECTORS;
    clients(&client([30, 30, most - 60])).expect("the bound in three lists");
    let Err(Some(error)) = clients(&client([30, 30, most - 59])) else {
        panic!("one selector past the bound passes");
    };
    assert_eq!(error.setting.as_deref(), Some("client[0]"), "{error}");
}
