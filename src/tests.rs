use super::policy::*;
use std::time::Duration;

#[cfg(not(feature = "dpdk"))]
#[allow(dead_code)]
mod wire {
    include!("../bpf/src/wire.rs");
}

#[test]
fn service_backend_is_explicit() {
    let cfg = TEMPLATE.replace("forwarding = \"kernel\"", "");
    let defaults = Config::parse(TEMPLATE).unwrap();
    assert_eq!(defaults.forwarding, Forwarding::Kernel);
    assert!(defaults.irq.enabled && defaults.flow.enabled && defaults.flow.rps_adaptive);
    assert_eq!(defaults.flow.mode, Mode::Rps);
    assert_eq!(Config::parse(&cfg).unwrap().forwarding, Forwarding::Kernel);
    assert_eq!(
        Config::parse(&format!("forwarding=\"dpdk\"\n{cfg}"))
            .unwrap()
            .forwarding,
        Forwarding::Dpdk
    );
    for (value, mode) in [("generic", Mode::Generic), ("native", Mode::Native)] {
        let explicit = TEMPLATE.replace("mode = \"rps\"", &format!("mode = \"{value}\""));
        assert_eq!(Config::parse(&explicit).unwrap().flow.mode, mode);
    }
    assert!(Config::parse(&format!("forwarding=\"other\"\n{cfg}")).is_err());
}

#[test]
fn rps_word_order_and_cpu_sets() {
    use crate::device::rps_mask;
    for mask in 1..=255u32 {
        let selected = (0..8).filter(|i| mask & (1 << i) != 0).collect();
        assert_eq!(rps_mask(&selected), format!("{mask:08x}"));
    }
    assert_eq!(
        rps_mask(&list("0,31-33,63,65").unwrap()),
        "00000002,80000003,80000001"
    );
    assert_eq!(rps_mask(&list("4,6-7").unwrap()), "000000d0");
    let fixed = TEMPLATE.replace("rps_adaptive = true", "rps_adaptive = false");
    assert!(!Config::parse(&fixed).unwrap().flow.rps_adaptive);
}

#[test]
fn legacy_xdp_restore_journal() {
    let json = r#"{"masks":[["eth0",2,"rx-0","0f"]],"irqs":{}}"#;
    let recovered: crate::device::Journal = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&recovered).unwrap(), json);
}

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
    let legacy = TEMPLATE
        .lines()
        .filter(|line| !line.starts_with("rps_"))
        .collect::<Vec<_>>()
        .join("\n");
    let flow = Config::parse(&legacy).unwrap().flow;
    assert!(!flow.rps_adaptive);
    assert_eq!(flow.rps_cooldown_ms, 30000);
    assert!(
        Config::parse(&TEMPLATE.replace("rps_cooldown_ms = 30000", "rps_cooldown_ms = 0")).is_err()
    );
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
fn active_vectors_split_then_follow_load_within_the_pool() {
    let mut cfg = Config::parse(TEMPLATE).unwrap().irq;
    cfg.consecutive = 2;
    cfg.cooldown_ms = 1000;
    let mut links = Links::new();
    for (irq, cpu) in [(1, 4), (2, 4), (3, 5)] {
        links.insert(
            irq,
            Binding {
                dev: format!("eth{irq}"),
                index: irq,
                irq,
                cpu,
                pool: Set::from([4, 5, 6, 7]),
                up: true,
            },
        );
    }
    let active = Set::from([1, 2, 3]);
    let hot = Busy::from([(4, 7000), (5, 9500), (6, 1500), (7, 3000)]);
    let mut d = Decision::default();
    assert!(d
        .decide(&cfg, &links, &active, &hot, Duration::ZERO)
        .is_none());
    let (irq, dst) = d
        .decide(&cfg, &links, &active, &hot, Duration::from_secs(1))
        .unwrap();
    assert_eq!((irq.cpu, dst), (4, 6));
    links.get_mut(&irq.irq).unwrap().cpu = dst;
    let shifted = Busy::from([(4, 100), (5, 200), (6, 9500), (7, 1500)]);
    for ms in [1500, 2000] {
        assert!(d
            .decide(&cfg, &links, &active, &shifted, Duration::from_millis(ms))
            .is_none());
    }
    let (second, dst) = d
        .decide(&cfg, &links, &active, &shifted, Duration::from_secs(3))
        .unwrap();
    assert_eq!((second.irq, dst), (irq.irq, 7));
    let only = Links::from([(
        1,
        Binding {
            pool: Set::from([4]),
            ..links[&1].clone()
        },
    )]);
    for s in 4..8 {
        assert!(d
            .decide(&cfg, &only, &active, &hot, Duration::from_secs(s))
            .is_none());
    }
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
fn interleaved_choices_preserve_quotas() {
    let mut cfg = Config::parse(TEMPLATE).unwrap().flow;
    for load in [
        Busy::from([(1, 0), (4, 0), (7, 0), (9, 0)]),
        Busy::from([(0, 9999), (32, 10000), (65, 9998)]),
        Busy::from([(0, 0), (2, 2000), (7, 2001), (21, 8700)]),
    ] {
        for slack in [0, 20, 100] {
            cfg.slack_points = slack;
            let floor = *load.values().min().unwrap();
            let mut total = 0u64;
            let mut prefixes = Vec::new();
            for (&cpu, &busy) in &load {
                if busy <= floor + 100 * slack {
                    total += u64::from((10000 - busy).max(1));
                    prefixes.push((total, cpu));
                }
            }
            for n in [1, 2, 3, 7, 16, 255, 256, 65536] {
                cfg.choices = n;
                let mut got = choices(&load, &cfg).unwrap();
                got.sort_unstable();
                let expected = (0..u64::from(n))
                    .map(|i| {
                        let needle = (2 * i + 1) * total / (2 * u64::from(n));
                        prefixes.iter().find(|(end, _)| *end > needle).unwrap().1
                    })
                    .collect::<Vec<_>>();
                assert_eq!(got, expected);
            }
        }
    }
}

#[test]
fn equal_capacity_spreads_each_cycle_across_sparse_cpus() {
    let mut cfg = Config::parse(TEMPLATE).unwrap().flow;
    for count in 1..=32 {
        let load: Busy = (0..count).map(|n| (3 * n + 1, 1200)).collect();
        cfg.choices = count * 7;
        let schedule = choices(&load, &cfg).unwrap();
        let cpus: Vec<_> = load.keys().copied().collect();
        for chunk in schedule.chunks(count as usize) {
            assert_eq!(chunk, cpus);
        }
    }
}

#[test]
fn reject_ambiguous_policy_and_untrusted_tokens() {
    for (key, replacement) in [
        ("id = 1", "id = 63"),
        ("id = 1", "id = 0"),
        ("onlink=true", "process=\"bad;name\""),
        ("onlink=true", "destination=\"*:1; accept\""),
        ("onlink=true", "interface=\"foo;bar\""),
        ("onlink=true", "dscp=64"),
        ("onlink=true", "protocol=\"256\""),
        ("onlink=true", "mark=0"),
        ("onlink=true", "service=\"invalid\""),
        ("onlink=true", "protocol=\"gre\",destination=\"*:80\""),
        ("nat_attempts = 16", "nat_attempts = 0"),
        ("sessions = 65536", "sessions = 0"),
        ("udp_seconds = 30", "udp_seconds = 0"),
        ("interval_seconds = 86400", "interval_seconds = 0"),
    ] {
        assert!(
            Config::parse(&TEMPLATE.replace(key, replacement)).is_err(),
            "{key}"
        );
    }
}

#[test]
fn pmtu_template_and_validation() {
    let mut raw: toml::Value = toml::from_str(TEMPLATE).unwrap();
    let routing = raw["routing"].as_table_mut().unwrap();
    let section = routing.remove("pmtu").unwrap();
    let inherited = Config::parse(&toml::to_string(&raw).unwrap())
        .unwrap()
        .routing
        .pmtu;
    assert_eq!(
        inherited.maximum_ipv4 as i64,
        section["maximum_ipv4"].as_integer().unwrap()
    );
    assert_eq!(
        inherited.maximum_ipv6 as i64,
        section["maximum_ipv6"].as_integer().unwrap()
    );
    for (name, value) in [
        ("minimum_ipv4", 67),
        ("minimum_ipv6", 1279),
        ("maximum_ipv6", 65536),
        ("maximum_ipv4", 500),
        ("cache_seconds", 0),
        ("paths", 0),
    ] {
        let mut bad = section.clone();
        bad[name] = toml::Value::Integer(value);
        raw["routing"]
            .as_table_mut()
            .unwrap()
            .insert("pmtu".into(), bad);
        assert!(
            Config::parse(&toml::to_string(&raw).unwrap()).is_err(),
            "{name}"
        );
    }
    let mut partial = section.clone();
    partial.as_table_mut().unwrap().remove("maximum_ipv6");
    raw["routing"]
        .as_table_mut()
        .unwrap()
        .insert("pmtu".into(), partial);
    assert!(Config::parse(&toml::to_string(&raw).unwrap()).is_err());
}

#[test]
fn interface_mss_limits() {
    let cfg = Config::parse(TEMPLATE).unwrap();
    assert!(cfg.routing.pmtu.adjust_mss.is_empty());
    let limits = TEMPLATE.replace(
        "adjust_mss = {}",
        "adjust_mss = { eth0 = { ipv4 = 1200, ipv6 = 1440 } }",
    );
    let cfg = Config::parse(&limits).unwrap();
    assert_eq!(cfg.routing.pmtu.adjust_mss["eth0"].ipv4, 1200);
    for bad in [
        limits.replace("ipv4 = 1200", "ipv4 = 1"),
        limits.replace("eth0 = {", r#""../dev" = {"#),
        limits.replace("ipv6 = 1440", "ipv6 = 65536"),
        limits.replace("adjust_mss =", "mistyped_mss ="),
    ] {
        assert!(Config::parse(&bad).is_err());
    }
    let low = TEMPLATE.replace("maximum_ipv4 = 1500", "maximum_ipv4 = 1280");
    assert!(Config::parse(&low).is_ok());
}

#[test]
fn tcp_ack_shortcut_and_reverse_authorization_match_tables() {
    for k in 0..384 {
        let state = k / 64;
        let flags = k & 31;
        if crate::decision::established_ack(state, flags) {
            assert_eq!(
                crate::rules::transition(
                    state,
                    k & 32 != 0,
                    k & 2 != 0,
                    k & 16 != 0,
                    k & 1 != 0,
                    k & 4 != 0
                ),
                state
            );
        }
    }
    for k in 0..32 {
        let live = crate::decision::reply_live(
            k & 1 != 0,
            k & 2 != 0,
            k & 4 != 0,
            k & 8 != 0,
            k & 16 != 0,
        );
        assert_eq!(live, crate::rules::permit(true, k == 15, false, false));
    }
}

#[test]
fn independent_ports_and_rule_syntax() {
    let base = TEMPLATE.replace("auto_interfaces = true", "auto_interfaces = false");
    let named = base.replace(
        "onlink=true,output=\"direct\"",
        "interface=\"eth0\",output=\"uplink\"",
    );
    let cfg = Config::parse(&named).unwrap();
    let ports = cfg.routing.port_ids().unwrap();
    assert_eq!(ports["eth0"], 1);
    assert_eq!(ports["eth1"], 0);
    let order = named.replace(
        r#"managed_interfaces = ["eth0", "eth1"]"#,
        r#"managed_interfaces = ["eth1", "eth0"]"#,
    );
    assert_eq!(cfg, Config::parse(&order).unwrap());
    let with_acl = format!("{base}\n{}", include_str!("../examples/one-way.toml"));
    assert!(Config::parse(&with_acl).is_ok());
    for bad in [
        base.replace("[routing]", "[routing]\nlan = \"eth1\""),
        base.replace("[routing]", "[routing]\nwan = \"eth0\""),
        base.replace("managed_interfaces = [", "managed_interfaces = [\"eth0\","),
        base.replace("onlink=true", "interface=\"missing\""),
        base.replace("onlink=true", "onlink=true,action=\"drop\""),
        base.replace("output=\"direct\"", "action=\"allow\""),
        with_acl.replace("action=\"allow\"", "output=\"allow\""),
        with_acl.replace("action=\"allow\"", "action=\"drop\",output=\"direct\""),
        with_acl.replace("action=\"allow\"", "action=\"block\""),
        with_acl.replace("host_input=true,", ""),
        with_acl.replace("interface=\"eth0\",host_input", "host_input"),
    ] {
        assert!(Config::parse(&bad).is_err());
    }
}

#[test]
fn direct_only_and_capacity() {
    let mut cfg: toml::Value = toml::from_str(TEMPLATE).unwrap();
    let r = cfg["routing"].as_table_mut().unwrap();
    r.remove("managed_interfaces");
    r.remove("outputs");
    r.get_mut("relay_io")
        .unwrap()
        .as_table_mut()
        .unwrap()
        .remove("ports");
    let text = toml::to_string(&cfg).unwrap();
    assert!(Config::parse(&text)
        .unwrap()
        .routing
        .port_ids()
        .unwrap()
        .is_empty());
    cfg["routing"]["relay_io"]["enabled"] = true.into();
    assert!(Config::parse(&toml::to_string(&cfg).unwrap()).is_err());
    let mut r = Config::parse(TEMPLATE).unwrap().routing;
    r.managed_interfaces = (0..62).map(|n| format!("v{n}")).collect();
    r.validate().unwrap();
    let ids = r.port_ids().unwrap();
    assert_eq!(ids.values().copied().collect::<Set>(), (0..=62).collect());
    r.managed_interfaces.push("extra".into());
    assert!(r.validate().is_err());
}
