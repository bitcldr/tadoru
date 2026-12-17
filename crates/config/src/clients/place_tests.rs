//! The place of a refusal of a client: `client[2].subnets`, and `client[1]` for the client as a
//! whole.

use super::*;

/// The setting of a refusal of a client, as `from_text` gives it.
fn setting_of(text: &str) -> Option<String> {
    from_text(text, Path::new("/etc/tadoru/clients.toml"))
        .expect_err("this file is refused")
        .setting
}

/// A refusal of one client names the place of that client, with its index from 0, and the
/// member of the refusal: `client[2].subnets`. Breaks: `in_client` leaving the index out; the
/// loop counting the clients from 1.
#[test]
fn a_refusal_of_a_client_names_its_place() {
    let file = "
[[client]]
name = \"one\"
addresses = [\"192.168.1.1\"]

[[client]]
name = \"two\"
addresses = [\"192.168.1.2\"]

[[client]]
name = \"three\"
subnets = [\"not a subnet\"]
";
    assert_eq!(setting_of(file).as_deref(), Some("client[2].subnets"));
    let at_one = file.replace("name = \"two\"", "name = \"Two Words\"");
    assert_eq!(setting_of(&at_one).as_deref(), Some("client[1].name"));
    let group = file.replace("name = \"two\"", "name = \"two\"\ngroup = \"nosuch\"");
    assert_eq!(setting_of(&group).as_deref(), Some("client[1].group"));
}

/// A client with no selector is refused as a whole, as `client[1]`. Breaks: the whole client
/// named `client` with no place.
#[test]
fn a_client_with_no_selector_names_its_place_alone() {
    let file = "
[[client]]
name = \"one\"
addresses = [\"192.168.1.1\"]

[[client]]
name = \"two\"
";
    assert_eq!(setting_of(file).as_deref(), Some("client[1]"));
}

/// An address that an earlier client holds is refused in the loop, and names the later client.
/// Breaks: the earlier client named.
#[test]
fn a_shared_address_names_the_later_client() {
    let file = "
[[client]]
name = \"one\"
addresses = [\"192.168.1.1\"]

[[client]]
name = \"two\"
addresses = [\"192.168.1.1\"]
";
    assert_eq!(setting_of(file).as_deref(), Some("client[1].addresses"));
}

/// An address of the first client, written as a subnet of one address by the second, is found
/// after the loop, and names the client of the subnet, in either order of the two. The same
/// client holding both names itself. Breaks: `written_twice` naming the client of the
/// address; the place of the id counted from the table, where `default` is id 0.
#[test]
fn an_address_written_twice_names_the_client_of_the_subnet() {
    let address_first = "
[[client]]
name = \"one\"
addresses = [\"10.0.0.1\"]

[[client]]
name = \"two\"
subnets = [\"10.0.0.1/32\"]
";
    assert_eq!(
        setting_of(address_first).as_deref(),
        Some("client[1].subnets")
    );
    let subnet_first = "
[[client]]
name = \"one\"
subnets = [\"10.0.0.1/32\"]

[[client]]
name = \"two\"
addresses = [\"10.0.0.1\"]
";
    assert_eq!(
        setting_of(subnet_first).as_deref(),
        Some("client[0].subnets")
    );
    let itself = "
[[client]]
name = \"one\"
addresses = [\"192.168.1.1\"]

[[client]]
name = \"two\"
addresses = [\"10.0.0.1\"]
subnets = [\"10.0.0.1/32\"]
";
    assert_eq!(setting_of(itself).as_deref(), Some("client[1].subnets"));
}

/// A refusal of a group keeps the place of the group, and does not take a client place.
/// Breaks: the group refusal passed through `in_client`.
#[test]
fn a_refusal_of_a_group_keeps_its_place() {
    let file = "
[[client]]
name = \"one\"
addresses = [\"192.168.1.1\"]

[[group]]
name = \"kids\"
sources = \"all\"
mode = \"maybe\"
";
    assert_eq!(setting_of(file).as_deref(), Some("group.kids.mode"));
}
