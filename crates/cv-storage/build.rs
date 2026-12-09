fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/storage.proto");
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure()
        .skip_debug([
            ".cloudverve.storage.v1.ExecuteRequest",
            ".cloudverve.storage.v1.ExecuteReply",
            ".cloudverve.storage.v1.ValidateDrbdRequest",
            ".cloudverve.storage.v1.FenceForRecoveryRequest",
            ".cloudverve.storage.v1.FenceForRecoveryReply",
        ])
        .compile_protos(&["proto/storage.proto"], &["proto"])?;
    Ok(())
}
