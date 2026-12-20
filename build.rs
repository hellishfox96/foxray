fn main() {
    let revision = include_str!("BUILD_REVISION")
        .trim()
        .parse::<u16>()
        .expect("BUILD_REVISION должен содержать номер сборки от 1 до 65535");
    assert!(revision > 0, "Номер сборки должен начинаться с 1");
    let base = env!("CARGO_PKG_VERSION");
    let build_version = if revision == 1 { base.to_owned() } else { format!("{base}.{revision}") };
    println!("cargo:rustc-env=FOXRAY_BUILD_VERSION={build_version}");
    println!("cargo:rerun-if-changed=BUILD_REVISION");

    // Интерфейс, тёмная тема в стиле Windows 11.
    let cfg = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/app.slint", cfg).expect("ошибка в ui/app.slint");

    // На Windows: просить права администратора при запуске (нужны для TUN).
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        use embed_manifest::manifest::ExecutionLevel;
        use embed_manifest::{embed_manifest, new_manifest};
        embed_manifest(new_manifest("Foxray").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("не удалось встроить манифест");
        let mut res = winresource::WindowsResource::new();
        res.set_icon("ui/app.ico");
        // Идентификаторы используются в src/gui/jumplist.rs.
        res.set_icon_with_id("ui/jump/power.ico", "101");
        res.set_icon_with_id("ui/jump/quit.ico", "102");
        let numeric_version = [
            env!("CARGO_PKG_VERSION_MAJOR"),
            env!("CARGO_PKG_VERSION_MINOR"),
            env!("CARGO_PKG_VERSION_PATCH"),
        ]
        .into_iter()
        .map(|part| part.parse::<u16>().expect("Часть версии должна помещаться в u16"))
        .chain([if revision == 1 { 0 } else { revision }])
        .fold(0_u64, |version, part| (version << 16) | u64::from(part));
        use winresource::VersionInfo;
        res.set("FileVersion", &build_version);
        res.set("ProductVersion", &build_version);
        res.set_version_info(VersionInfo::FILEVERSION, numeric_version);
        res.set_version_info(VersionInfo::PRODUCTVERSION, numeric_version);
        // Название в меню панели задач, «Открыть с помощью» и т. п.
        res.set("FileDescription", "Foxray");
        res.set("ProductName", "Foxray");
        res.compile().expect("не удалось встроить ресурсы Windows");
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=ui/app.ico");
    println!("cargo:rerun-if-changed=ui/jump/power.ico");
    println!("cargo:rerun-if-changed=ui/jump/quit.ico");
}
