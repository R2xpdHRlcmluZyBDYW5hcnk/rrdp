use std::{env, path::PathBuf, process::Command};

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    assert!(
        matches!(arch.as_str(), "aarch64" | "x86_64")
            && env::var("CARGO_CFG_TARGET_OS").unwrap() == "linux"
    );
    println!("cargo:rerun-if-changed=bpf/router.bpf.c");
    println!("cargo:rerun-if-env-changed=CLANG");
    println!("cargo:rerun-if-env-changed=CPATH");
    let triple = Command::new("gcc")
        .arg("-print-multiarch")
        .output()
        .expect("gcc");
    let include = format!(
        "/usr/include/{}",
        String::from_utf8(triple.stdout).unwrap().trim()
    );
    for name in ["router", "fast"] {
        println!("cargo:rerun-if-changed=bpf/{name}.bpf.c");
        let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join(format!("{name}.bpf.o"));
        let mut clang = Command::new(env::var("CLANG").unwrap_or_else(|_| "clang".into()));
        if let Some(paths) = env::var_os("CPATH") {
            for path in env::split_paths(&paths).filter(|p| p.is_absolute()) {
                clang.arg(format!(
                    "-fdebug-prefix-map={}=/usr/include",
                    path.display()
                ));
            }
        }
        let ok = clang
            .args([
                "-O2",
                "-g",
                "-Wall",
                "-Werror",
                "-target",
                "bpfel",
                "-mcpu=v3",
                "-fdebug-compilation-dir=.",
                "-I",
                &include,
                "-c",
                &format!("bpf/{name}.bpf.c"),
                "-o",
            ])
            .arg(out)
            .status()
            .expect("clang with BPF backend");
        assert!(ok.success(), "XDP compile failed");
    }
}
