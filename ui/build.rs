fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("slint/app.slint", config).expect("compiling slint/app.slint");
    println!("cargo:rerun-if-changed=../client/assets/icon.png");
    println!("cargo:rerun-if-changed=../client/assets/aac-icon.png");
}
