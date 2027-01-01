use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    if env::var_os("CARGO_FEATURE_DPDK").is_some() {
        dpdk();
    }
    assert!(
        matches!(
            env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str(),
            "x86_64" | "aarch64"
        ) && env::var("CARGO_CFG_TARGET_OS").unwrap() == "linux"
    );
    println!("cargo:rerun-if-changed=bpf/src");
    println!("cargo:rerun-if-changed=bpf/Cargo.lock");
    println!("cargo:rerun-if-changed=bpf/Cargo.toml");
    println!("cargo:rerun-if-env-changed=ROUTER_BPF_DIR");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let dir = if let Some(dir) = env::var_os("ROUTER_BPF_DIR") {
        PathBuf::from(dir)
    } else {
        println!("cargo:rerun-if-changed=build-bpf.sh");
        let status = Command::new("bash")
            .arg("build-bpf.sh")
            .arg(out.join("bpf"))
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTC")
            .env_remove("RUSTDOC")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("CARGO_BUILD_TARGET")
            .status()
            .expect("Rust BPF build");
        assert!(status.success(), "Rust BPF compilation failed");
        out.join("bpf")
    };
    for name in ["router", "fast", "tcp"] {
        let src = dir.join(format!("{name}.o"));
        println!("cargo:rerun-if-changed={}", src.display());
        fs::copy(src, out.join(format!("{name}.bpf.o"))).unwrap();
    }
}

fn dpdk() {
    println!("cargo:rerun-if-changed=src/dpdk/eth.c");
    for key in ["PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR", "DPDK_CC"] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let pc = |arg: &str| {
        let out = Command::new("pkg-config")
            .args(["--static", arg, "libdpdk"])
            .output()
            .expect("pkg-config");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(
        pc("--modversion").trim().starts_with("26.11."),
        "DPDK 26.11 required"
    );
    let obj = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("eth.o");
    let cc = env::var("DPDK_CC").unwrap_or_else(|_| "cc".into());
    assert!(Command::new(cc)
        .args(pc("--cflags").split_whitespace())
        .args([
            "-fPIC",
            "-O3",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            "src/dpdk/eth.c",
            "-o"
        ])
        .arg(&obj)
        .status()
        .unwrap()
        .success());
    println!("cargo:rustc-link-arg={}", obj.display());
    // Preserve the PMD constructors and their link order from libdpdk.pc.
    for flag in pc("--libs").split_whitespace() {
        println!("cargo:rustc-link-arg={flag}");
    }
    // Rust links with -nodefaultlibs. Armv8 outline atomics from DPDK
    // are in the target's libgcc archive, following its static PMDs.
    if env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64" {
        println!("cargo:rustc-link-arg=-lgcc");
    }
    // GNU ld also needs the libc linker script after DPDK's TLS references.
    println!("cargo:rustc-link-arg=-lc");
}
