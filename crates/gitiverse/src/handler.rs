use std::path::{Path, PathBuf};

use gitiverse_node::NodeError;
use serde::Serialize;

/// Outcome of installing or uninstalling the native `gitiverse://` protocol handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandlerInstallResult {
    pub platform: &'static str,
    pub target_path: PathBuf,
    pub binary_path: PathBuf,
    pub installed: bool,
}

/// Returns the macOS application bundle path (`~/Applications/Gitiverse.app`).
#[must_use]
pub fn macos_bundle_path(home: &Path) -> PathBuf {
    home.join("Applications").join("Gitiverse.app")
}

/// Returns the Linux XDG desktop entry path (`$XDG_DATA_HOME/applications/gitiverse-handler.desktop`).
#[must_use]
pub fn linux_desktop_path(data_home: &Path) -> PathBuf {
    data_home
        .join("applications")
        .join("gitiverse-handler.desktop")
}

/// Renders the AppleScript applet source that forwards `gitiverse://` URLs to `gitiverse open`.
#[must_use]
pub fn render_macos_applescript(gitiverse_bin: &Path) -> String {
    let raw = gitiverse_bin.to_string_lossy();
    let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "on open location this_URL\n    do shell script (quoted form of \"{escaped}\") & \" open \" & (quoted form of this_URL)\nend open location\n"
    )
}

/// Renders the Linux XDG `.desktop` entry registering `x-scheme-handler/gitiverse`.
#[must_use]
pub fn render_linux_desktop_entry(gitiverse_bin: &Path) -> String {
    let raw = gitiverse_bin.to_string_lossy();
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!(
        "[Desktop Entry]\nType=Application\nName=Gitiverse\nComment=Open gitiverse:// magic links\nExec=\"{escaped}\" open %u\nTerminal=false\nNoDisplay=true\nMimeType=x-scheme-handler/gitiverse;\n"
    )
}

/// Installs the OS-native `gitiverse://` custom URI scheme handler invoking `gitiverse_bin open <url>`.
pub fn install_handler(gitiverse_bin: &Path) -> Result<HandlerInstallResult, NodeError> {
    if gitiverse_bin.as_os_str().is_empty() {
        return Err(NodeError::InvalidInput(
            "gitiverse binary path cannot be empty".to_owned(),
        ));
    }
    install_handler_platform(gitiverse_bin)
}

/// Resolves the binary path recorded by `install-handler`, preferring a stable Homebrew symlink (`<prefix>/opt/<formula>/bin/<name>`, then `<prefix>/bin/<name>`) when `exe` resolves inside a Homebrew Cellar.
#[must_use]
pub fn resolve_handler_binary_path(exe: &Path) -> PathBuf {
    let canon = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    if let Some((prefix, formula, bin_name)) = parse_homebrew_cellar_binary(&canon) {
        let opt_candidate = prefix.join("opt").join(formula).join("bin").join(bin_name);
        if opt_candidate.canonicalize().ok().as_deref() == Some(canon.as_path()) {
            return opt_candidate;
        }
        let bin_candidate = prefix.join("bin").join(bin_name);
        if bin_candidate.canonicalize().ok().as_deref() == Some(canon.as_path()) {
            return bin_candidate;
        }
    }
    canon
}

fn parse_homebrew_cellar_binary(
    canon: &Path,
) -> Option<(PathBuf, &std::ffi::OsStr, &std::ffi::OsStr)> {
    let bin_name = canon.file_name()?;
    let bin_dir = canon.parent()?;
    if bin_dir.file_name()? != "bin" {
        return None;
    }
    let version_dir = bin_dir.parent()?;
    let _ = version_dir.file_name()?;
    let formula_dir = version_dir.parent()?;
    let formula = formula_dir.file_name()?;
    let cellar_dir = formula_dir.parent()?;
    if cellar_dir.file_name()? != "Cellar" {
        return None;
    }
    let prefix = cellar_dir.parent()?;
    if prefix.as_os_str().is_empty() {
        return None;
    }
    Some((prefix.to_path_buf(), formula, bin_name))
}

/// Removes the OS-native `gitiverse://` custom URI scheme handler registration.
pub fn uninstall_handler() -> Result<HandlerInstallResult, NodeError> {
    uninstall_handler_platform()
}

/// Opens `url` in the user's default web browser.
pub fn open_url_in_browser(url: &str) -> Result<(), NodeError> {
    open_url_in_browser_platform(url)
}

#[cfg(target_os = "macos")]
const LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

#[cfg(target_os = "macos")]
fn resolve_home_dir() -> Result<PathBuf, NodeError> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| NodeError::Config("HOME environment variable is not set".to_owned()))
}

#[cfg(target_os = "macos")]
fn plist_buddy(info_plist: &Path, command: &str, ignore_failure: bool) -> Result<(), NodeError> {
    let out = std::process::Command::new("/usr/libexec/PlistBuddy")
        .arg("-c")
        .arg(command)
        .arg(info_plist)
        .output()?;
    if !out.status.success() && !ignore_failure {
        return Err(NodeError::Config(format!(
            "PlistBuddy command {command:?} failed on {}: {}",
            info_plist.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_handler_platform(gitiverse_bin: &Path) -> Result<HandlerInstallResult, NodeError> {
    let home = resolve_home_dir()?;
    let bundle = macos_bundle_path(&home);
    let apps_dir = bundle
        .parent()
        .ok_or_else(|| NodeError::Config("invalid macOS application bundle path".to_owned()))?;
    std::fs::create_dir_all(apps_dir)?;

    if bundle.exists() {
        let _ = std::process::Command::new(LSREGISTER_PATH)
            .arg("-u")
            .arg(&bundle)
            .status();
        std::fs::remove_dir_all(&bundle)?;
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp_script = std::env::temp_dir().join(format!(
        "gitiverse-handler-{}-{nanos}.applescript",
        std::process::id()
    ));
    let source = render_macos_applescript(gitiverse_bin);
    std::fs::write(&temp_script, source)?;

    let compile_out = std::process::Command::new("/usr/bin/osacompile")
        .arg("-o")
        .arg(&bundle)
        .arg(&temp_script)
        .output();
    let _ = std::fs::remove_file(&temp_script);

    let compile_out = compile_out?;
    if !compile_out.status.success() {
        return Err(NodeError::Config(format!(
            "osacompile failed for {}: {}",
            bundle.display(),
            String::from_utf8_lossy(&compile_out.stderr).trim()
        )));
    }

    let info_plist = bundle.join("Contents").join("Info.plist");
    plist_buddy(&info_plist, "Delete :CFBundleIdentifier", true)?;
    plist_buddy(
        &info_plist,
        "Add :CFBundleIdentifier string io.exadev.gitiverse.handler",
        false,
    )?;
    plist_buddy(&info_plist, "Delete :CFBundleName", true)?;
    plist_buddy(&info_plist, "Add :CFBundleName string Gitiverse", false)?;
    plist_buddy(&info_plist, "Delete :CFBundleURLTypes", true)?;
    plist_buddy(&info_plist, "Add :CFBundleURLTypes array", false)?;
    plist_buddy(&info_plist, "Add :CFBundleURLTypes:0 dict", false)?;
    plist_buddy(
        &info_plist,
        "Add :CFBundleURLTypes:0:CFBundleURLName string io.exadev.gitiverse",
        false,
    )?;
    plist_buddy(
        &info_plist,
        "Add :CFBundleURLTypes:0:CFBundleURLSchemes array",
        false,
    )?;
    plist_buddy(
        &info_plist,
        "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string gitiverse",
        false,
    )?;

    let reg_out = std::process::Command::new(LSREGISTER_PATH)
        .arg("-f")
        .arg(&bundle)
        .output()?;
    if !reg_out.status.success() {
        return Err(NodeError::Config(format!(
            "lsregister failed for {}: {}",
            bundle.display(),
            String::from_utf8_lossy(&reg_out.stderr).trim()
        )));
    }

    Ok(HandlerInstallResult {
        platform: "macos",
        target_path: bundle,
        binary_path: gitiverse_bin.to_path_buf(),
        installed: true,
    })
}

#[cfg(target_os = "macos")]
fn uninstall_handler_platform() -> Result<HandlerInstallResult, NodeError> {
    let home = resolve_home_dir()?;
    let bundle = macos_bundle_path(&home);
    if bundle.exists() {
        let _ = std::process::Command::new(LSREGISTER_PATH)
            .arg("-u")
            .arg(&bundle)
            .status();
        std::fs::remove_dir_all(&bundle)?;
    }
    Ok(HandlerInstallResult {
        platform: "macos",
        target_path: bundle,
        binary_path: PathBuf::new(),
        installed: false,
    })
}

#[cfg(target_os = "macos")]
fn open_url_in_browser_platform(url: &str) -> Result<(), NodeError> {
    let out = std::process::Command::new("/usr/bin/open")
        .arg(url)
        .output()?;
    if !out.status.success() {
        return Err(NodeError::Config(format!(
            "failed to open browser for {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resolve_xdg_data_home() -> Result<PathBuf, NodeError> {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            NodeError::Config(
                "cannot resolve XDG data directory: neither XDG_DATA_HOME nor HOME is set"
                    .to_owned(),
            )
        })?;
    Ok(home.join(".local").join("share"))
}

#[cfg(target_os = "linux")]
fn install_handler_platform(gitiverse_bin: &Path) -> Result<HandlerInstallResult, NodeError> {
    let data_home = resolve_xdg_data_home()?;
    let desktop_path = linux_desktop_path(&data_home);
    let apps_dir = desktop_path
        .parent()
        .ok_or_else(|| NodeError::Config("invalid Linux desktop entry path".to_owned()))?;
    std::fs::create_dir_all(apps_dir)?;
    std::fs::write(&desktop_path, render_linux_desktop_entry(gitiverse_bin))?;

    let mime_out = std::process::Command::new("xdg-mime")
        .args([
            "default",
            "gitiverse-handler.desktop",
            "x-scheme-handler/gitiverse",
        ])
        .output()?;
    if !mime_out.status.success() {
        return Err(NodeError::Config(format!(
            "xdg-mime registration failed: {}",
            String::from_utf8_lossy(&mime_out.stderr).trim()
        )));
    }
    let _ = std::process::Command::new("update-desktop-database")
        .arg(apps_dir)
        .status();

    Ok(HandlerInstallResult {
        platform: "linux",
        target_path: desktop_path,
        binary_path: gitiverse_bin.to_path_buf(),
        installed: true,
    })
}

#[cfg(target_os = "linux")]
fn uninstall_handler_platform() -> Result<HandlerInstallResult, NodeError> {
    let data_home = resolve_xdg_data_home()?;
    let desktop_path = linux_desktop_path(&data_home);
    if desktop_path.exists() {
        std::fs::remove_file(&desktop_path)?;
    }
    if let Some(apps_dir) = desktop_path.parent() {
        let _ = std::process::Command::new("update-desktop-database")
            .arg(apps_dir)
            .status();
    }
    Ok(HandlerInstallResult {
        platform: "linux",
        target_path: desktop_path,
        binary_path: PathBuf::new(),
        installed: false,
    })
}

#[cfg(target_os = "linux")]
fn open_url_in_browser_platform(url: &str) -> Result<(), NodeError> {
    let out = std::process::Command::new("xdg-open").arg(url).output()?;
    if !out.status.success() {
        return Err(NodeError::Config(format!(
            "failed to open browser for {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn install_handler_platform(gitiverse_bin: &Path) -> Result<HandlerInstallResult, NodeError> {
    let bin_escaped = gitiverse_bin.to_string_lossy().replace('"', "\\\"");
    let cmd_value = format!("\"{bin_escaped}\" open \"%1\"");

    for args in [
        [
            "add",
            "HKCU\\Software\\Classes\\gitiverse",
            "/ve",
            "/d",
            "URL:Gitiverse Protocol",
            "/f",
        ],
        [
            "add",
            "HKCU\\Software\\Classes\\gitiverse",
            "/v",
            "URL Protocol",
            "/d",
            "",
            "/f",
        ],
        [
            "add",
            "HKCU\\Software\\Classes\\gitiverse\\shell\\open\\command",
            "/ve",
            "/d",
            &cmd_value,
            "/f",
        ],
    ] {
        let out = std::process::Command::new("reg.exe").args(args).output()?;
        if !out.status.success() {
            return Err(NodeError::Config(format!(
                "reg.exe failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }

    Ok(HandlerInstallResult {
        platform: "windows",
        target_path: PathBuf::from(r"HKCU\Software\Classes\gitiverse"),
        binary_path: gitiverse_bin.to_path_buf(),
        installed: true,
    })
}

#[cfg(target_os = "windows")]
fn uninstall_handler_platform() -> Result<HandlerInstallResult, NodeError> {
    let _ = std::process::Command::new("reg.exe")
        .args(["delete", "HKCU\\Software\\Classes\\gitiverse", "/f"])
        .status();
    Ok(HandlerInstallResult {
        platform: "windows",
        target_path: PathBuf::from(r"HKCU\Software\Classes\gitiverse"),
        binary_path: PathBuf::new(),
        installed: false,
    })
}

#[cfg(target_os = "windows")]
fn open_url_in_browser_platform(url: &str) -> Result<(), NodeError> {
    let out = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .output()?;
    if !out.status.success() {
        return Err(NodeError::Config(format!(
            "failed to open browser for {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn install_handler_platform(_gitiverse_bin: &Path) -> Result<HandlerInstallResult, NodeError> {
    Err(NodeError::Config(
        "protocol handler installation is only supported on macOS, Linux, and Windows".to_owned(),
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn uninstall_handler_platform() -> Result<HandlerInstallResult, NodeError> {
    Err(NodeError::Config(
        "protocol handler removal is only supported on macOS, Linux, and Windows".to_owned(),
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn open_url_in_browser_platform(url: &str) -> Result<(), NodeError> {
    Err(NodeError::Config(format!(
        "opening {url} automatically is unsupported on this platform"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_paths_safely_for_macos_and_linux_handlers() {
        let weird_path = PathBuf::from(r#"/opt/My "Gitiverse" Dir/100%/bin\gitiverse"#);

        let script = render_macos_applescript(&weird_path);
        assert!(script.starts_with("on open location this_URL\n"));
        assert!(script.contains(r#"(quoted form of "/opt/My \"Gitiverse\" Dir/100%/bin\\gitiverse") & " open " & (quoted form of this_URL)"#));
        assert!(script.ends_with("end open location\n"));

        let desktop = render_linux_desktop_entry(&weird_path);
        assert!(desktop.contains("[Desktop Entry]\n"));
        assert!(
            desktop.contains(r#"Exec="/opt/My \"Gitiverse\" Dir/100%%/bin\\gitiverse" open %u"#)
        );
        assert!(desktop.contains("MimeType=x-scheme-handler/gitiverse;\n"));
        assert!(desktop.contains("NoDisplay=true\n"));
    }

    #[test]
    fn computes_expected_target_paths() {
        assert_eq!(
            macos_bundle_path(Path::new("/Users/alice")),
            PathBuf::from("/Users/alice/Applications/Gitiverse.app")
        );
        assert_eq!(
            linux_desktop_path(Path::new("/home/alice/.local/share")),
            PathBuf::from("/home/alice/.local/share/applications/gitiverse-handler.desktop")
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolves_stable_homebrew_symlinks_for_cellar_binaries() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();

        let cellar_version = root.join("Cellar/gitiverse/0.3.0");
        let cellar_bin = cellar_version.join("bin/gitiverse");
        std::fs::create_dir_all(cellar_bin.parent().unwrap()).unwrap();
        std::fs::write(&cellar_bin, b"#!/bin/sh\n").unwrap();

        let opt_dir = root.join("opt");
        std::fs::create_dir_all(&opt_dir).unwrap();
        symlink("../Cellar/gitiverse/0.3.0", opt_dir.join("gitiverse")).unwrap();

        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_link = bin_dir.join("gitiverse");
        symlink("../Cellar/gitiverse/0.3.0/bin/gitiverse", &bin_link).unwrap();

        // Prefers <prefix>/opt/<formula>/bin/<name> whether invoked via Cellar or prefix bin.
        let expected_opt = root.join("opt/gitiverse/bin/gitiverse");
        assert_eq!(resolve_handler_binary_path(&cellar_bin), expected_opt);
        assert_eq!(resolve_handler_binary_path(&bin_link), expected_opt);

        // Falls back to <prefix>/bin/<name> when opt symlink is absent.
        std::fs::remove_file(opt_dir.join("gitiverse")).unwrap();
        assert_eq!(resolve_handler_binary_path(&cellar_bin), bin_link);

        // Non-Cellar binary resolves to its canonical path unchanged.
        let cargo_bin = root.join("cargo/bin/gitiverse");
        std::fs::create_dir_all(cargo_bin.parent().unwrap()).unwrap();
        std::fs::write(&cargo_bin, b"#!/bin/sh\n").unwrap();
        assert_eq!(resolve_handler_binary_path(&cargo_bin), cargo_bin);
    }
}
