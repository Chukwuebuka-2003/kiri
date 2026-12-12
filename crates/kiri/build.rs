//! Compiles the Kiri Share build key into official releases; the work is
//! in build_share_key.rs, which kiri-win's build script includes too.

include!("build_share_key.rs");

fn main() {
    println!("cargo:rerun-if-changed=build_share_key.rs");
    println!("cargo:rerun-if-changed=linux-cold-text.ld");
    write_share_build_key();
    // On native Linux builds (linked via cc / GNU ld), place cold subsystems
    // (CRI/containerd gRPC stack and Wasmtime/Cranelift) in a contiguous
    // section separate from hot Docker daemon code so page-fault readahead
    // does not pull unused cold code into VmRSS.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if target_os == "linux" && !host.is_empty() && host == target {
        let env_key = format!("CARGO_TARGET_{}_LINKER", target.to_ascii_uppercase().replace('-', "_"));
        let linker = std::env::var(&env_key).unwrap_or_default();
        if !linker.ends_with("lld") {
            let script = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default()).join("linux-cold-text.ld");
            if let Some(s) = script.to_str()
                && !s.contains(',')
            {
                println!("cargo:rustc-link-arg-bin=kiri=-Wl,-T,{s}");
            }
        }
    }
}
