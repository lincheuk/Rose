use super::*;

#[test]
fn a_single_port_parses() {
    let set = PortSet::parse("443").unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(set.first(), 443);
    assert!(set.contains(443));
    assert!(!set.contains(442) && !set.contains(444));
    assert_eq!(set.iter().collect::<Vec<_>>(), [443]);
    assert_eq!(set, PortSet::single(443));
}

#[test]
fn lists_and_ranges_parse() {
    let set = PortSet::parse("443,20000-20002").unwrap();
    assert_eq!(set.len(), 4);
    assert_eq!(set.first(), 443);
    assert_eq!(set.iter().collect::<Vec<_>>(), [443, 20000, 20001, 20002]);
    for port in [443, 20000, 20001, 20002] {
        assert!(set.contains(port), "{port}");
    }
    for port in [1, 442, 444, 19999, 20003, 65535] {
        assert!(!set.contains(port), "{port}");
    }
    assert_eq!(set.to_string(), "443,20000-20002");
}

#[test]
fn the_first_port_listed_names_the_set() {
    let set = PortSet::parse("20000-20002,443").unwrap();
    assert_eq!(set.first(), 20000);
    assert_eq!(set.iter().next(), Some(443));
    let set = PortSet::parse("9000, 80").unwrap();
    assert_eq!(set.first(), 9000);
}

#[test]
fn overlapping_and_adjacent_ranges_merge() {
    let set = PortSet::parse("10-20,15-30,31-40,50,51,50").unwrap();
    assert_eq!(set.to_string(), "10-40,50-51");
    assert_eq!(set.len(), 33);
    let all = PortSet::parse("1-65535,7").unwrap();
    assert_eq!(all.len(), 65535);
    assert!(all.contains(1) && all.contains(65535));
}

#[test]
fn nth_walks_the_set_in_order() {
    let set = PortSet::parse("7,100-102,9").unwrap();
    let ports: Vec<u16> = (0..set.len()).map(|index| set.nth(index)).collect();
    assert_eq!(ports, [7, 9, 100, 101, 102]);
    assert_eq!(ports, set.iter().collect::<Vec<_>>());
    // Out of range wraps around instead of panicking.
    assert_eq!(set.nth(5), 7);
}

#[test]
fn union_keeps_the_first_port() {
    let set = PortSet::single(443).union(&PortSet::parse("20000-20001,443").unwrap());
    assert_eq!(set.first(), 443);
    assert_eq!(set.to_string(), "443,20000-20001");
    assert_eq!(set.len(), 3);
}

#[test]
fn malformed_sets_are_rejected() {
    for text in [
        "", "0", "65536", "a", "5-", "-5", "20-10", "1,,2", "1,", "1-2-3", "0-5", "443;444",
    ] {
        assert!(PortSet::parse(text).is_err(), "{text:?} must be rejected");
    }
}
