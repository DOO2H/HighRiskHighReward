fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "ios" || target_os == "macos" {
        println!("cargo:rerun-if-changed=shim/darwin_net.c");
        cc::Build::new()
            .file("shim/darwin_net.c")
            .warnings(true)
            .compile("darwin_net");
    }
}
