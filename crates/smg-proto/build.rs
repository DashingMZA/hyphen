fn main() {
    println!("cargo:rerun-if-changed=proto/smg.proto");
    let fds = protox::compile(["proto/smg.proto"], ["proto"]).expect("compile smg.proto");
    prost_build::Config::new()
        .skip_debug([
            "smg.v1.Offer",
            "smg.v1.PairStart",
            "smg.v1.PairReply",
            "smg.v1.PairConfirm",
            "smg.v1.PairResult",
        ])
        .compile_fds(fds)
        .expect("generate prost code");
}
