use super::policy::*;
use std::time::Duration;

#[test]
fn effective_mask() {
    let all = list("0-7").unwrap();
    let four = list("4-7").unwrap();
    assert_eq!(select(&all, &all, "auto").unwrap(), all);
    assert_eq!(select(&all, &four, "auto").unwrap(), four);
    assert!(select(&all, &four, "1-4").is_err());
    assert_eq!(select(&all, &four, "4,7").unwrap(), Set::from([4, 7]));
    assert!(select(&all, &Set::new(), "auto").is_err());
    assert!(list("7-4").is_err());
}
#[test]
fn strict_config() {
    assert!(Config::parse(TEMPLATE).is_ok());
    for key in [
        "interval_ms",
        "cpus",
        "slots",
        "interfaces",
        "queue_size",
        "enabled",
        "mode",
    ] {
        let bad = TEMPLATE.replace(&format!("{key} ="), "typo =");
        assert!(Config::parse(&bad).is_err());
    }
    assert!(Config::parse(&TEMPLATE.replace("eth0", "../x")).is_err());
}
#[test]
fn all_irq_order_classes() {
    let mut cfg = Config::parse(TEMPLATE).unwrap().irq;
    cfg.busy_percent = 50;
    cfg.gap_points = 20;
    cfg.consecutive = 2;
    let all = list("4-7").unwrap();
    let mut checked = 0;
    for &src in &all {
        let others: Vec<u32> = all.iter().copied().filter(|&c| c != src).collect();
        for mask in 0..8 {
            for occupied in 0..8 {
                for levels in 0..216 {
                    let mut load = Busy::from([(src, 5000)]);
                    let mut pool = Set::from([src]);
                    let mut links = Links::new();
                    let mut valid = Vec::new();
                    for (i, &c) in others.iter().enumerate() {
                        let value = (levels / 6u32.pow(i as u32)) % 6 * 1000;
                        load.insert(c, value);
                        if mask & (1 << i) != 0 {
                            pool.insert(c);
                        }
                        if occupied & (1 << i) != 0 {
                            links.insert(
                                c,
                                Binding {
                                    dev: "busy".into(),
                                    index: c,
                                    irq: c,
                                    cpu: c,
                                    pool: all.clone(),
                                    up: true,
                                },
                            );
                        } else if value <= 3000 && pool.contains(&c) {
                            valid.push((value, c));
                        }
                    }
                    links.insert(
                        89,
                        Binding {
                            dev: "test".into(),
                            index: 2,
                            irq: 89,
                            cpu: src,
                            pool,
                            up: true,
                        },
                    );
                    let mut d = Decision::default();
                    let active = Set::from([89]);
                    assert!(d
                        .decide(&cfg, &links, &active, &load, Duration::ZERO)
                        .is_none());
                    let got = d.decide(&cfg, &links, &active, &load, Duration::from_secs(1));
                    assert_eq!(
                        got.map(|(b, c)| (b.irq, c)),
                        valid.into_iter().min().map(|(_, c)| (89, c))
                    );
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 55296);
}
#[test]
fn reset_and_cooldown() {
    let mut cfg = Config::parse(TEMPLATE).unwrap().irq;
    cfg.busy_percent = 50;
    cfg.gap_points = 20;
    cfg.consecutive = 2;
    cfg.cooldown_ms = 500;
    let b = Binding {
        dev: "test".into(),
        index: 1,
        irq: 10,
        cpu: 0,
        pool: list("0-1").unwrap(),
        up: true,
    };
    let mut d = Decision::default();
    let links = Links::from([(10, b)]);
    let mut check = |ms, active: bool, load| {
        d.decide(
            &cfg,
            &links,
            &if active { Set::from([10]) } else { Set::new() },
            &Busy::from([(0, load), (1, 3000)]),
            Duration::from_millis(ms),
        )
        .is_some()
    };
    assert!(!check(0, true, 5000));
    assert!(!check(1, false, 5000));
    assert!(!check(2, true, 5000));
    assert!(!check(3, true, 4999));
    assert!(!check(4, true, 5000));
    assert!(check(5, true, 5000));
    assert!(!check(504, true, 5000));
    assert!(!check(505, true, 5000));
    assert!(check(506, true, 5000));
}
#[test]
fn new_slot_weights() {
    let mut cfg = Config::parse(TEMPLATE).unwrap().flow;
    cfg.slack_points = 10;
    let w = choices(&Busy::from([(1, 9000), (2, 1100), (3, 1500)]), &cfg).unwrap();
    assert!(!w.contains(&1) && w.contains(&2) && w.contains(&3));
    assert!(choices(&Busy::new(), &cfg).is_err());
    assert_eq!(
        choices(&Busy::from([(2, 10000)]), &cfg).unwrap(),
        vec![2; cfg.choices as usize]
    );
}

#[test]
fn reject_ambiguous_policy_and_untrusted_tokens() {
    for (key, replacement) in [
        ("id = 1", "id = 63"),
        ("id = 1", "id = 0"),
        ("mark_shift = 24", "mark_shift = 25"),
        ("exclude_marks = []", "exclude_marks = [16777216]"),
        (
            "exclude_ports = []",
            r#"exclude_ports = [{direction="dst",protocol="tcp",ports="1; accept"}]"#,
        ),
        (
            "exclude_interfaces = [\"lo\"]",
            r#"exclude_interfaces = ["foo;bar"]"#,
        ),
        ("dscp = []", r#"dscp = [{value=64,output="uplink"}]"#),
        ("dscp = []", r#"dscp = [{value=4,output="missing"}]"#),
        ("admission_priority = 300", "admission_priority = 99"),
        ("interval_seconds = 86400", "interval_seconds = 0"),
    ] {
        assert!(
            Config::parse(&TEMPLATE.replace(key, replacement)).is_err(),
            "{key}"
        );
    }
}
