use std::{env, fs, path::PathBuf, process::Command};

fn main() {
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
    for name in ["router", "fast"] {
        let src = dir.join(format!("{name}.o"));
        println!("cargo:rerun-if-changed={}", src.display());
        fs::copy(src, out.join(format!("{name}.bpf.o"))).unwrap();
    }
}
