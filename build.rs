fn main() {
    println!("cargo:rerun-if-env-changed=FROSTGATE_CDN");
    println!("cargo:rerun-if-env-changed=FROSTGATE_PUBLIC_KEY");
    println!("cargo:rerun-if-changed=ui");
    tauri_build::build()
}
