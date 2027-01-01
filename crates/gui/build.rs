fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    // Lets the tests find elements by their labels. Left out of releases.
    let debug = std::env::var_os("PROFILE").is_some_and(|p| p == "debug");
    let config = config.with_debug_info(debug);
    slint_build::compile_with_config("ui/app.slint", config).expect("failed to compile ui/app.slint");
}
