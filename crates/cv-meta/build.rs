#[cfg(feature = "raft")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/meta.proto");
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::compile_protos("proto/meta.proto")?;
    Ok(())
}

#[cfg(not(feature = "raft"))]
fn main() {}
