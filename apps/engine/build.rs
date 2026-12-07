use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let libinjection = Path::new("third-party/libinjection/src");
    let sqli = libinjection.join("libinjection_sqli.c");
    if !sqli.is_file() {
        return Err("libinjection source is missing. Run git submodule update --init from the repository root.".into());
    }
    println!("cargo:rerun-if-changed={}", libinjection.display());
    println!("cargo:rerun-if-changed=src/libinjection_shim.c");
    cc::Build::new()
        .file(sqli)
        .file("src/libinjection_shim.c")
        .include(libinjection)
        .warnings(false)
        .compile("waf_libinjection_sqli");
    println!("cargo:rerun-if-changed=proto/runtime.proto");
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure().compile_with_config(
        config,
        &[std::path::PathBuf::from("proto/runtime.proto")],
        &[
            std::path::PathBuf::from("proto"),
            protoc_bin_vendored::include_path()?,
        ],
    )?;
    Ok(())
}
