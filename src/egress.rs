//! Kernel mode only. Keep the TCP link private to this process and journal
//! queue ownership before tc changes a device. Keep mq as the root on multiqueue devices.
use crate::{
    device::{index, Journal},
    policy::{Config, Congestion, Forwarding, Qdisc},
    rules,
    xdp::{rc, Object},
};
use anyhow::{ensure, Context, Result};
use libbpf_sys as b;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Socket, Type};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    process::Command,
    ptr,
};

pub struct TcpPolicy {
    _link: OwnedFd,
    obj: Object,
    errors: Vec<u64>,
    last: u64,
}

impl TcpPolicy {
    pub fn report(&mut self) -> Result<()> {
        let fd = self.obj.fd(c"rr_cc_errors", size_of::<u64>())?;
        rc(unsafe {
            b::bpf_map_lookup_elem(
                fd,
                ptr::from_ref(&0u32).cast(),
                self.errors.as_mut_ptr().cast(),
            )
        })?;
        let total = self.errors.iter().sum();
        if total != self.last {
            eprintln!("TCP BBR selection failed on {total} connections since startup");
            self.last = total;
        }
        Ok(())
    }
}

pub fn tcp_policy(cfg: &Config) -> Result<Option<TcpPolicy>> {
    if cfg.forwarding != Forwarding::Kernel || cfg.tcp_congestion_control == Congestion::System {
        return Ok(None);
    }
    // Load and check the module from userspace before using a non-sleeping
    // BPF callback. The temporary socket never connects or changes defaults.
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket
        .set_tcp_congestion(b"bbr")
        .context("TCP BBR unavailable, load tcp_bbr or select system")?;
    ensure!(
        socket.tcp_congestion()?.split(|c| *c == 0).next() == Some(b"bbr"),
        "TCP BBR readback"
    );
    let mut cookie = 0u64;
    let mut len = size_of::<u64>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            ptr::from_mut(&mut cookie).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("network namespace cookie");
    }
    ensure!(
        cookie != 0 && len as usize == size_of::<u64>(),
        "invalid network namespace cookie"
    );
    let obj = Object::from_bytes(include_bytes!(concat!(env!("OUT_DIR"), "/tcp.bpf.o")))?;
    rc(unsafe { b::bpf_object__load(obj.0) }).context("load TCP policy")?;
    let fd = obj.fd(c"rr_netns", size_of::<u64>())?;
    rc(unsafe {
        b::bpf_map_update_elem(
            fd,
            ptr::from_ref(&0u32).cast(),
            ptr::from_ref(&cookie).cast(),
            0,
        )
    })?;
    let prog = unsafe { b::bpf_object__find_program_by_name(obj.0, c"rr_congestion".as_ptr()) };
    ensure!(!prog.is_null(), "missing sockops program");
    let cpus = rc(unsafe { b::libbpf_num_possible_cpus() })?;
    ensure!(cpus > 0, "no possible CPUs");
    let root = fs::File::open("/sys/fs/cgroup")?;
    let link = rc(unsafe {
        b::bpf_link_create(
            b::bpf_program__fd(prog),
            root.as_raw_fd(),
            b::BPF_CGROUP_SOCK_OPS,
            ptr::null(),
        )
    })
    .context("attach TCP sockops policy")?;
    info!("TCP BBR policy attached");
    Ok(Some(TcpPolicy {
        _link: unsafe { OwnedFd::from_raw_fd(link) },
        obj,
        errors: vec![0; cpus as usize],
        last: 0,
    }))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Queue {
    kind: String,
    handle: String,
    #[serde(default)]
    root: bool,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    options: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
pub struct Saved {
    dev: String,
    id: u32,
    old: Queue,
    kind: String,
    handle: String,
    installed: Option<Queue>,
}

fn tc(args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("tc")
        .args(args)
        .output()
        .context("execute tc")?;
    ensure!(
        out.status.success(),
        "tc {args:?}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(out.stdout)
}

fn read(dev: &str) -> Result<Vec<Queue>> {
    Ok(serde_json::from_slice(&tc(&[
        "-j", "qdisc", "show", "dev", dev,
    ])?)?)
}

fn location(q: &Queue) -> Vec<&str> {
    match &q.parent {
        Some(p) => vec!["parent", p],
        None => vec!["root"],
    }
}

fn replace(dev: &str, q: &Queue, handle: &str, kind: &str) -> Result<()> {
    let mut args = vec!["qdisc", "replace", "dev", dev];
    args.extend(location(q));
    args.extend(["handle", handle, kind]);
    tc(&args)?;
    Ok(())
}

fn slot(queues: &[Queue], old: &Queue) -> Option<Queue> {
    queues
        .iter()
        .find(|q| q.root == old.root && q.parent == old.parent)
        .cloned()
}

// tc cannot recreate a kernel-assigned zero handle on an individual mq
// leaf. Give a restored default leaf a stable handle for the next start.
fn handles(slot: u16) -> (String, String) {
    (
        format!("{:x}:", 0x4000 + slot),
        format!("{:x}:", 0x5000 + slot),
    )
}

fn leaf(parent: &str) -> Option<u16> {
    let i = u16::from_str_radix(parent.split_once(':')?.1, 16).ok()?;
    (1..=0xfff).contains(&i).then_some(i)
}

impl Saved {
    fn owns(&self, live: &Queue) -> bool {
        live.kind == self.kind
            && live.handle == self.handle
            && self.installed.as_ref().is_none_or(|q| q == live)
    }

    pub fn restore(&self) -> Result<()> {
        let dev = &self.dev;
        if !Path::new(&format!("/sys/class/net/{dev}")).try_exists()? || index(dev)? != self.id {
            return Ok(());
        }
        let current = read(dev)?;
        let Some(q) = slot(&current, &self.old) else {
            return Ok(());
        };
        if !rules::restore_queue(
            index(dev)? == self.id,
            q.root == self.old.root && q.parent == self.old.parent,
            self.owns(&q),
        ) {
            return Ok(());
        }
        if q.kind == "mq"
            && current.iter().any(|child| {
                child
                    .parent
                    .as_ref()
                    .is_some_and(|p| p.starts_with(&q.handle))
                    && child.handle != "0:"
                    && child
                        .parent
                        .as_deref()
                        .and_then(leaf)
                        .is_none_or(|i| child.handle != handles(i).1)
            })
        {
            // A foreign leaf or a failed leaf rollback still needs its parent.
            return Ok(());
        }
        if q.root {
            // Removing our root reattaches the kernel's current default.
            tc(&["qdisc", "del", "dev", dev, "root", "handle", &q.handle])?;
        } else {
            let i = q
                .parent
                .as_deref()
                .and_then(leaf)
                .context("invalid mq leaf")?;
            replace(dev, &q, &handles(i).1, &self.old.kind)?;
        }
        let restored = slot(&read(dev)?, &self.old);
        ensure!(
            restored.is_some_and(|v| if q.root {
                v.handle == "0:"
            } else {
                v.kind == self.old.kind
            }),
            "qdisc restore readback on {dev}"
        );
        Ok(())
    }
}

fn plan(dev: &str, id: u32, queues: &[Queue], goal: &str) -> Result<Vec<Saved>> {
    let Some(root) = queues.iter().find(|q| q.root) else {
        return Ok(Vec::new());
    };
    let mq = root.kind == "mq";
    let mut changes = Vec::new();
    for q in queues {
        let child = q.parent.as_deref().and_then(|p| {
            let (major, _) = p.split_once(':')?;
            (major.trim_start_matches('0')
                == root.handle.strip_suffix(':')?.trim_start_matches('0'))
            .then(|| leaf(p))
            .flatten()
        });
        let (handle, restored) = handles(child.unwrap_or(0));
        let plain = matches!(q.kind.as_str(), "fq" | "fq_codel" | "pfifo_fast")
            && (q.handle == "0:" || (mq && q.handle == restored));
        if !rules::queue_target(mq, q.root, child.is_some(), plain, q.kind != goal) {
            continue;
        }
        ensure!(
            !queues
                .iter()
                .any(|v| v.handle == handle || (v.handle == restored && v != q)),
            "qdisc handle conflict on {dev}"
        );
        changes.push(Saved {
            dev: dev.to_owned(),
            id,
            old: q.clone(),
            kind: goal.to_owned(),
            handle,
            installed: None,
        });
    }
    Ok(changes)
}

#[derive(Default)]
pub struct Ports(BTreeMap<String, u32>);
impl Ports {
    pub fn reconcile(&mut self, cfg: &Config, journal: &mut Journal) -> Result<()> {
        if cfg.forwarding != Forwarding::Kernel {
            return Ok(());
        }
        let goal = match cfg.qdisc {
            Qdisc::System => return Ok(()),
            Qdisc::Fq => "fq",
            Qdisc::FqCodel => "fq_codel",
        };
        let mut names = BTreeSet::new();
        if cfg.routing.enabled {
            names.extend([&cfg.routing.lan, &cfg.routing.wan]);
        }
        if cfg.flow.enabled {
            names.extend(&cfg.flow.interfaces);
        }
        for name in names {
            if !Path::new(&format!("/sys/class/net/{name}")).try_exists()? {
                self.0.remove(name);
                continue;
            }
            let id = index(name)?;
            if self.0.get(name) == Some(&id) {
                continue;
            }
            let queues = read(name)?;
            // Devices initially have no root until their first link-up.
            if !queues.iter().any(|q| q.root) {
                continue;
            }
            let mut changes = plan(name, id, &queues, goal)?;
            // A kernel-created mq has major zero. Linux rejects grafting a
            // child at :N until the mq root has a nonzero class handle.
            if !changes.is_empty()
                && queues
                    .iter()
                    .any(|q| q.root && q.kind == "mq" && q.handle == "0:")
            {
                let old = queues.iter().find(|q| q.root).unwrap().clone();
                ensure!(
                    queues.iter().all(|q| q.root
                        || matches!(q.kind.as_str(), "clsact" | "ingress")
                        || (q.handle == "0:"
                            && matches!(q.kind.as_str(), "fq" | "fq_codel" | "pfifo_fast"))),
                    "custom mq leaves on {name}"
                );
                let handle = "7000:";
                journal.qdiscs.push(Saved {
                    dev: name.clone(),
                    id,
                    old: old.clone(),
                    kind: "mq".into(),
                    handle: handle.into(),
                    installed: None,
                });
                journal.save()?;
                ensure!(
                    index(name)? == id && read(name)? == queues,
                    "mq changed on {name}"
                );
                replace(name, &old, handle, "mq")?;
                let named = read(name)?;
                let installed = slot(&named, &old).context("missing mq")?;
                let saved = journal.qdiscs.last_mut().unwrap();
                ensure!(
                    index(name)? == id
                        && saved.owns(&installed)
                        && named
                            .iter()
                            .filter(|q| q.parent.as_deref().is_some_and(|p| p.starts_with(handle)))
                            .count()
                            == queues
                                .iter()
                                .filter(|q| q.parent.as_deref().is_some_and(|p| p.starts_with(':')))
                                .count(),
                    "mq topology changed on {name}"
                );
                saved.installed = Some(installed);
                journal.save()?;
                changes = plan(name, id, &named, goal)?;
            }
            if !changes.is_empty() {
                let start = journal.qdiscs.len();
                journal.qdiscs.extend(changes);
                journal.save()?;
                for saved in &journal.qdiscs[start..] {
                    ensure!(
                        index(name)? == id
                            && slot(&read(name)?, &saved.old).as_ref() == Some(&saved.old),
                        "qdisc changed on {name}"
                    );
                    replace(name, &saved.old, &saved.handle, goal)?;
                }
                let live = read(name)?;
                ensure!(index(name)? == id, "interface replaced {name}");
                for saved in &mut journal.qdiscs[start..] {
                    let q = slot(&live, &saved.old).context("missing queue")?;
                    ensure!(saved.owns(&q), "qdisc readback on {name}");
                    saved.installed = Some(q);
                }
                journal.save()?;
                info!(
                    "Applied {goal} to {} queues on {name}",
                    journal.qdiscs.len() - start
                );
            }
            self.0.insert(name.clone(), id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changes(json: &str, target: &str) -> Vec<Saved> {
        let q: Vec<Queue> = serde_json::from_str(json).unwrap();
        plan("eth0", 2, &q, target).unwrap()
    }

    #[test]
    fn keep_mq_and_ignore_nondefault_or_foreign_queues() {
        for (root, major) in [("0:", ""), ("123:", "123")] {
            let json = format!(
                r#"[
                {{"kind":"mq","handle":"{root}","root":true}},
                {{"kind":"fq","handle":"0:","parent":"{major}:1"}},
                {{"kind":"fq","handle":"0:","parent":"{major}:2"}},
                {{"kind":"fq_codel","handle":"0:","parent":"{major}:3"}},
                {{"kind":"fq","handle":"7:","parent":"{major}:4"}},
                {{"kind":"cake","handle":"8:","parent":"{major}:5"}},
                {{"kind":"clsact","handle":"ffff:","parent":"ffff:fff1"}},
                {{"kind":"fq","handle":"0:","parent":"5:6"}}]"#
            );
            let batch = changes(&json, "fq_codel");
            assert_eq!(batch.len(), 2);
            assert_ne!(batch[0].handle, batch[1].handle);
            assert!(batch.iter().all(|s| !s.old.root && s.old.kind == "fq"));
            assert_eq!(changes(&json, "fq").len(), 1);
        }
    }

    #[test]
    fn restore_only_the_installed_queue() {
        let auto = r#"[{"kind":"fq","handle":"0:","root":true}]"#;
        assert!(changes(auto, "fq").is_empty());
        let mut saved = changes(auto, "fq_codel").pop().unwrap();
        let mut q = saved.old.clone();
        assert!(!saved.owns(&q));
        q.kind = saved.kind.clone();
        q.handle = saved.handle.clone();
        assert!(saved.owns(&q));
        saved.installed = Some(q.clone());
        let saved: Saved = serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
        q.options = serde_json::json!({"limit":23});
        assert!(!saved.owns(&q));
        for kind in ["noqueue", "cake", "htb", "mqprio"] {
            assert!(changes(&auto.replace("fq", kind), "fq").is_empty());
        }
    }

    #[test]
    fn defaults_legacy_and_opt_out() {
        let old = crate::policy::TEMPLATE
            .lines()
            .filter(|l| !l.starts_with("qdisc =") && !l.starts_with("tcp_congestion_control ="))
            .collect::<Vec<_>>()
            .join("\n");
        let active = Config::parse(&old).unwrap();
        assert_eq!(active, Config::parse(crate::policy::TEMPLATE).unwrap());
        assert_eq!(active.qdisc, Qdisc::FqCodel);
        assert_eq!(active.tcp_congestion_control, Congestion::Bbr);
        let bypass = Config::parse(&format!(
            "qdisc='system'\ntcp_congestion_control='system'\n{old}"
        ))
        .unwrap();
        assert!(tcp_policy(&bypass).unwrap().is_none());
        let mut ports = Ports::default();
        let mut journal = Journal::default();
        ports.reconcile(&bypass, &mut journal).unwrap();
        let mut dpdk = active;
        dpdk.forwarding = Forwarding::Dpdk;
        assert!(tcp_policy(&dpdk).unwrap().is_none());
        ports.reconcile(&dpdk, &mut journal).unwrap();
        assert!(ports.0.is_empty() && journal.qdiscs.is_empty());
        for line in [
            "qdisc='bbr'",
            "tcp_congestion_control='fq'",
            "qdisc='fq; tc'",
        ] {
            assert!(Config::parse(&format!("{line}\n{old}")).is_err());
        }
    }
}
