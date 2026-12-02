fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/node.proto");
    println!("cargo:rerun-if-changed=proto/network.proto");
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::compile_protos("proto/node.proto")?;
    prost_build::Config::new()
        .btree_map(["."])
        .skip_debug([".cloudverve.network.v1.MintWorkloadIdentityReply"])
        .compile_protos(&["proto/network.proto"], &["proto"])?;
    Ok(())
}
