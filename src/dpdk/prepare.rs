//! Opt-in preparation before NetworkManager sees the logical TAPs.
use super::{check_capture, iface, mac, pci, Ports};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{fs, path::Path, process::Command, thread, time::Duration};

fn run(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| program.to_owned())?;
    ensure!(
        out.status.success(),
        "{program} {}: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(out.stdout)
}

fn present(name: &str) -> Result<bool> {
    Ok(Path::new("/sys/class/net").join(name).try_exists()?)
}

fn slot(name: &str, device: &str) -> Result<()> {
    let path = Path::new("/sys/class/net").join(name).join("device");
    if device == "veth" {
        ensure!(
            fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
            "veth requires private netns"
        );
        let row: Value =
            serde_json::from_slice(&run("ip", &["-j", "-d", "link", "show", "dev", name])?)?;
        ensure!(row[0]["linkinfo"]["info_kind"] == "veth", "requires veth");
    } else {
        ensure!(
            pci(device)
                && fs::read_link(&path)?.ends_with(device)
                && fs::read_link(path.join("driver"))?.ends_with("r8169"),
            "unexpected PCI device on {name}"
        );
    }
    Ok(())
}

// Only absence is transient. Inspect both devices on every pass so a
// conflict on one port is reported even if the other never appears.
pub(super) fn wait(mut inspect: impl FnMut(usize) -> Result<bool>) -> Result<()> {
    let mut previous = [true; 2];
    loop {
        let present = [inspect(0)?, inspect(1)?];
        if present == [true; 2] {
            return Ok(());
        }
        if present != previous {
            eprintln!(
                "Waiting for DPDK devices (present: first={} second={})",
                present[0], present[1]
            );
            previous = present;
        }
        crate::notify_service(b"EXTEND_TIMEOUT_USEC=30000000\nSTATUS=Waiting for DPDK devices")?;
        thread::sleep(Duration::from_secs(2));
    }
}

pub(super) fn boot(names: &[String; 2], ports: &Ports, slots: &[String; 2]) -> Result<()> {
    ensure!(
        names[0] != names[1]
            && names.iter().chain(&ports.wire).all(|n| iface(n))
            && ports.wire.iter().all(|w| !names.contains(w))
            && ports.mac.iter().all(|m| mac(m).is_some()),
        "invalid boot ports"
    );
    let mut ready = [false; 2];
    // Validate both ports before changing either. Never down an active NIC
    // or replace other traffic-control rules. A retry may find a renamed port.
    wait(|i| {
        ready[i] = false;
        let (logical, wire) = (&names[i], &ports.wire[i]);
        let renamed = present(wire)?;
        if !renamed && !present(logical)? {
            return Ok(false);
        }
        ensure!(
            !renamed || !present(logical)?,
            "name collision on {logical}"
        );
        let dev = if renamed { wire } else { logical };
        slot(dev, &slots[i])?;
        let link: Value =
            serde_json::from_slice(&run("ip", &["-j", "address", "show", "dev", dev])?)?;
        let link = &link[0];
        ensure!(
            link["addr_info"].as_array().is_some_and(Vec::is_empty)
                && link["master"].is_null()
                && link["mtu"] == 1500,
            "in-use port {dev}"
        );
        let up = link["flags"]
            .as_array()
            .context("missing flags")?
            .iter()
            .any(|s| s == "UP");
        let q: Vec<Value> =
            serde_json::from_slice(&run("tc", &["-j", "qdisc", "show", "dev", dev])?)?;
        let cls = q.iter().any(|x| x["kind"] == "clsact");
        ensure!(
            !q.iter().any(|x| x["kind"] == "ingress"),
            "foreign ingress on {dev}"
        );
        if cls {
            ensure!(renamed, "foreign clsact on {dev}");
            let filters: Vec<Value> = serde_json::from_slice(&run(
                "tc",
                &["-j", "filter", "show", "dev", dev, "ingress"],
            )?)?;
            if !filters.is_empty() {
                check_capture(wire, &ports.mac[i])?;
                ready[i] = true;
            }
        }
        ensure!(!up || ready[i], "refusing to take over active {dev}");
        Ok(true)
    })?;
    for i in 0..2 {
        let w = &ports.wire[i];
        if !ready[i] {
            if !present(w)? {
                slot(&names[i], &slots[i])?;
                run("ip", &["link", "set", "dev", &names[i], "name", w])?;
            }
            slot(w, &slots[i])?;
            run("ip", &["link", "set", "dev", w, "address", &ports.mac[i]])?;
            run("ip", &["link", "set", "dev", w, "addrgenmode", "none"])?;
            let q: Vec<Value> =
                serde_json::from_slice(&run("tc", &["-j", "qdisc", "show", "dev", w])?)?;
            if !q.iter().any(|x| x["kind"] == "clsact") {
                run("tc", &["qdisc", "add", "dev", w, "clsact"])?;
            }
            run(
                "tc",
                &[
                    "filter", "add", "dev", w, "ingress", "matchall", "skip_hw", "action", "drop",
                ],
            )?;
        }
        check_capture(w, &ports.mac[i])?;
        run("ethtool", &["--disable-netlink", "-K", w, "gro", "off"])?;
        run("ip", &["link", "set", "dev", w, "allmulticast", "on"])?;
        if i == 1 {
            run("ip", &["link", "set", "dev", w, "promisc", "on"])?;
        }
        run("ip", &["link", "set", "dev", w, "up"])?;
    }
    Ok(())
}
