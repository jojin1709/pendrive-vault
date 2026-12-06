// PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only

fn main() {
    let cfg = slint_build::CompilerConfiguration::new().with_style("fluent-light".into());
    slint_build::compile_with_config("ui/app.slint", cfg).unwrap();

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("ui/icon.ico");
        let _ = res.compile();
    }
}
