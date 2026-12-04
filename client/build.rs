use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    // Dark theme.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/app.slint", config).expect("compiling ui/app.slint");

    println!("cargo:rerun-if-changed=assets/icon.png");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon_24.argb");
    println!("cargo:rerun-if-changed=assets/icon_32.argb");
    println!("cargo:rerun-if-changed=assets/icon_48.argb");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_resources();
    }
}

/// Embeds `assets/icon.ico`, a Windows application manifest (`asInvoker`,
/// Common Controls v6, PerMonitorV2 DPI, long paths), and a `VERSIONINFO` block
/// into the Windows executable so Explorer, Task Manager, and Alt+Tab show the
/// icon and `"add on me"`.
fn embed_windows_resources() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ico_path = manifest_dir.join("assets").join("icon.ico");
    let manifest_path = out_dir.join("add-on-me.exe.manifest");
    let rc_path = out_dir.join("add-on-me.rc");

    let ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
    let mut parts = ver.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let (maj, min, pat) = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="{maj}.{min}.{pat}.0" processorArchitecture="*" name="add-on-me" type="win32"/>
  <description>add on me</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
"#
    );
    fs::write(&manifest_path, manifest).expect("writing add-on-me.exe.manifest");

    let escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let manifest_escaped = manifest_path.to_string_lossy().replace('\\', "\\\\");
    let rc = format!(
        "1 ICON \"{escaped}\"\n\
         1 24 \"{manifest_escaped}\"\n\
         1 VERSIONINFO\n\
         FILEVERSION {maj},{min},{pat},0\n\
         PRODUCTVERSION {maj},{min},{pat},0\n\
         BEGIN\n\
           BLOCK \"StringFileInfo\"\n\
           BEGIN\n\
             BLOCK \"040904B0\"\n\
             BEGIN\n\
               VALUE \"FileDescription\", \"add on me\"\n\
               VALUE \"FileVersion\", \"{ver}\"\n\
               VALUE \"InternalName\", \"add-on-me\"\n\
               VALUE \"OriginalFilename\", \"add-on-me.exe\"\n\
               VALUE \"ProductName\", \"add on me\"\n\
               VALUE \"ProductVersion\", \"{ver}\"\n\
             END\n\
           END\n\
           BLOCK \"VarFileInfo\"\n\
           BEGIN\n\
             VALUE \"Translation\", 0x0409, 1200\n\
           END\n\
         END\n"
    );
    fs::write(&rc_path, rc).expect("writing add-on-me.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_path = out_dir.join("add-on-me-res.o");
        let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".into());
        let prefixed = format!("{arch}-w64-mingw32-windres");
        let candidates = [prefixed.as_str(), "windres"];
        for tool in candidates {
            let status = Command::new(tool)
                .args([
                    "-i",
                    rc_path.to_str().unwrap(),
                    "-o",
                    obj_path.to_str().unwrap(),
                    "-O",
                    "coff",
                ])
                .status();
            if let Ok(st) = status {
                if st.success() {
                    println!("cargo:rustc-link-arg={}", obj_path.display());
                    return;
                }
            }
        }
        println!("cargo:warning=windres not found; Windows .exe will not include embedded icon/metadata");
    } else {
        let res_path = out_dir.join("add-on-me-res.res");
        for tool in ["rc.exe", "rc", "llvm-rc"] {
            let status = Command::new(tool)
                .args(["/fo", res_path.to_str().unwrap(), rc_path.to_str().unwrap()])
                .status();
            if let Ok(st) = status {
                if st.success() {
                    println!("cargo:rustc-link-arg={}", res_path.display());
                    return;
                }
            }
        }
        println!("cargo:warning=rc.exe/llvm-rc not found; Windows .exe will not include embedded icon/metadata");
    }
}
