fn main() {
    println!("cargo:rerun-if-changed=proto/hyphen.proto");
    let fds = protox::compile(["proto/hyphen.proto"], ["proto"]).expect("compile hyphen.proto");
    prost_build::Config::new()
        .skip_debug([
            "hyphen.v1.Offer",
            "hyphen.v1.Html",
            "hyphen.v1.FileList",
            "hyphen.v1.FileEntry",
            "hyphen.v1.ImageRef",
            "hyphen.v1.PairStart",
            "hyphen.v1.PairReply",
            "hyphen.v1.PairConfirm",
            "hyphen.v1.PairResult",
        ])
        // Cloning an `Envelope` per peer then shares the image buffer.
        .bytes([".hyphen.v1.Offer.png"])
        .compile_fds(fds)
        .expect("generate prost code");
}
