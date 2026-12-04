fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/node.proto");
    println!("cargo:rerun-if-changed=proto/network.proto");
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure()
        .extern_path(".cloudverve.network.v1", "crate::network")
        .compile_protos(&["proto/node.proto"], &["proto"])?;
    let mut network = prost_build::Config::new();
    network.btree_map(["."]).skip_debug([
        ".cloudverve.network.v1.MintWorkloadIdentityReply",
        ".cloudverve.network.v1.RefreshWorkloadDelegationReply",
    ]);
    tonic_prost_build::configure().compile_with_config(
        network,
        &["proto/network.proto"],
        &["proto"],
    )?;
    Ok(())
}
