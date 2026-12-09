fn main() {
    // Slint's compiler recurses deeply on our full desktop UI tree; Windows MSVC defaults
    // to a 1 MiB main-thread stack, which overflows during `slint_build::compile_with_config`.
    let handle = std::thread::Builder::new()
        .name("slint-build".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
            slint_build::compile_with_config("slint/app.slint", config).expect("compiling slint/app.slint");
        })
        .expect("spawning slint-build thread");
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
    println!("cargo:rerun-if-changed=../client/assets/icon.png");
    println!("cargo:rerun-if-changed=../client/assets/aac-icon.png");
}
