/// Common Controls v6, which Tauri's tray and dialogs import from: without it in its
/// manifest, an integration test that runs a (mock) Tauri app fails to load
/// (STATUS_ENTRYPOINT_NOT_FOUND). The binary gets it from `tauri_build`.
const TEST_MANIFEST: &str = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*" />
    </dependentAssembly>
  </dependency>
</assembly>
"#;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let manifest = out.join("tests.manifest");
        std::fs::write(&manifest, TEST_MANIFEST).unwrap();
        println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-tests=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
    // A catalog added or changed rebuilds the embedded texts.
    println!("cargo:rerun-if-changed=locales");
    tauri_build::build()
}
