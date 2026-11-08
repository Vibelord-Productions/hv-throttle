//! Optional desktop convenience, never ownership of the authorization terminal.

use std::process::{Child, Stdio};

fn present(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

fn launch_allowed(manual: bool, ssh: bool, graphical: bool, requires_display: bool) -> bool {
    !manual && !ssh && (!requires_display || graphical)
}

fn browser_command(program: &str, url: &str) -> throttle_base::OrdinaryChildCommand {
    let mut command = throttle_base::ordinary_child_command(program);
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Best-effort desktop launch. `true` means only that a helper was spawned, not
/// that a browser is ready or authorization succeeded. Every caller must still
/// display its manual URL/code and complete the normal provider grant.
///
/// SSH sessions and displayless Linux hosts stay manual. A nonempty
/// `THROTTLE_NO_BROWSER` other than `0` requests manual approval on any host.
/// No process environment is mutated, no shell parses the URL, and no opener
/// inherits authorization stdin/stdout/stderr. This is not a `/dev/tty` sandbox
/// against an intentionally configured desktop helper.
pub fn open_browser(url: &str) -> bool {
    let manual = std::env::var_os("THROTTLE_NO_BROWSER")
        .is_some_and(|value| !value.is_empty() && value != "0");
    let ssh = ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .into_iter()
        .any(present);
    let graphical = present("DISPLAY") || present("WAYLAND_DISPLAY");
    if !launch_allowed(manual, ssh, graphical, cfg!(target_os = "linux")) {
        return false;
    }

    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(target_os = "linux")]
    let program = "xdg-open";
    #[cfg(target_os = "windows")]
    let program = "explorer";

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        // One owner per interactive launch, not Tokio's DNS/shared blocking
        // pool. Establish the reaper before spawning, and never wait for the
        // opener before presenting a paste prompt or polling a device grant.
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Child>(1);
        if std::thread::Builder::new()
            .name("oauth-browser-reaper".into())
            .spawn(move || {
                if let Ok(mut child) = receiver.recv() {
                    let _ = child.wait();
                }
            })
            .is_err()
        {
            return false;
        }
        let Ok(child) = browser_command(program, url).spawn() else {
            return false;
        };
        match sender.send(child) {
            Ok(()) => true,
            Err(error) => {
                let mut child = error.0;
                let _ = child.kill();
                let _ = child.wait();
                false
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = url;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_launch_policy_keeps_remote_and_displayless_auth_manual() {
        for graphical in [false, true] {
            for requires_display in [false, true] {
                assert!(!launch_allowed(true, false, graphical, requires_display));
                assert!(!launch_allowed(false, true, graphical, requires_display));
            }
        }
        assert!(!launch_allowed(false, false, false, true));
        assert!(launch_allowed(false, false, true, true));
        assert!(launch_allowed(false, false, false, false));
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::io::Write;
        use std::path::{Path, PathBuf};
        use std::process::Output;
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        const URL: &str =
            "https://example.invalid/authorize?state=synthetic&challenge=not-a-secret";
        const INPUT: &str = "manual-paste-marker";
        const PROBE: &str = "oauth::browser::tests::linux::browser_subprocess_probe";

        struct Scratch(PathBuf);
        impl Scratch {
            fn new() -> Self {
                use std::os::unix::fs::PermissionsExt;
                use std::sync::atomic::{AtomicU64, Ordering};
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let nonce = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let path = std::env::temp_dir().join(format!(
                    "throttle-browser-{}-{nonce}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir(&path).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
                let opener = path.join("xdg-open");
                std::fs::write(
                    &opener,
                    r##"#!/bin/sh
set -eu
root=$THROTTLE_BROWSER_PROBE_ROOT
printf '%s' "$1" > "$root/url"
: > "$root/entered"
if [ "$THROTTLE_BROWSER_PROBE_CASE" = hold ]; then
    while [ ! -f "$root/release" ]; do /bin/sleep 0.01; done
fi
if IFS= read -r stolen; then
    printf '%s' "$stolen" > "$root/stolen"
else
    : > "$root/stdin-eof"
fi
printf 'COOKIE-UI-MUST-NOT-REACH-STDOUT\n'
printf 'COOKIE-UI-MUST-NOT-REACH-STDERR\n' >&2
: > "$root/finished"
"##,
                )
                .unwrap();
                std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o700)).unwrap();
                Self(path)
            }
        }
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn wait_for(path: &Path, bound: Duration) -> bool {
            let deadline = Instant::now() + bound;
            while !path.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            path.exists()
        }

        fn probe(case: &str, sabotage: &str) -> (Output, bool, bool, bool) {
            let scratch = Scratch::new();
            let mut command =
                throttle_base::ordinary_child_command(std::env::current_exe().unwrap());
            command
                .args(["--exact", PROBE, "--nocapture", "--test-threads=1"])
                .env_clear()
                .env("HOME", &scratch.0)
                .env("PATH", format!("{}:/usr/bin:/bin", scratch.0.display()))
                .env("THROTTLE_BROWSER_PROBE_ROOT", &scratch.0)
                .env("THROTTLE_BROWSER_PROBE_CASE", case)
                .env("THROTTLE_BROWSER_PROBE_SABOTAGE", sabotage)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if case != "headless" && case != "wayland" {
                command.env("DISPLAY", ":synthetic");
            }
            if case == "wayland" {
                command.env("WAYLAND_DISPLAY", "synthetic-wayland");
            }
            if case == "manual" {
                command.env("THROTTLE_NO_BROWSER", "1");
            }
            if case == "missing" {
                command.env("PATH", scratch.0.join("no-bin"));
            }
            if ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"].contains(&case) {
                command.env(case, "synthetic-remote");
            }
            let mut child = command.spawn().unwrap();
            let mut input = child.stdin.take().unwrap();
            writeln!(input, "{INPUT}").unwrap();
            drop(input);

            let returned_before_release = if case == "hold" {
                let returned = wait_for(&scratch.0.join("returned"), Duration::from_secs(3));
                // Always release the owned mock, even if the causal assertion
                // is red. Never leave a blocked opener after detector sabotage.
                std::fs::write(scratch.0.join("release"), "").unwrap();
                returned
            } else {
                true
            };
            let deadline = Instant::now() + Duration::from_secs(6);
            while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if child.try_wait().unwrap().is_none() {
                let _ = child.kill();
            }
            let output = child.wait_with_output().unwrap();
            if matches!(case, "desktop" | "wayland" | "hold") || sabotage == "policy" {
                assert!(
                    wait_for(&scratch.0.join("entered"), Duration::from_secs(2)),
                    "expected owned mock was not launched"
                );
            }
            let entered = scratch.0.join("entered").exists();
            let eof = scratch.0.join("stdin-eof").exists();
            if entered {
                assert!(
                    wait_for(&scratch.0.join("finished"), Duration::from_secs(2)),
                    "owned mock did not finish"
                );
                assert_eq!(
                    std::fs::read_to_string(scratch.0.join("url")).unwrap(),
                    URL,
                    "URL must stay one literal argument"
                );
            }
            std::fs::remove_dir_all(&scratch.0).unwrap();
            assert!(!scratch.0.exists(), "private browser probe was not removed");
            (output, returned_before_release, entered, eof)
        }

        #[test]
        fn browser_subprocess_probe() {
            let Some(root) = std::env::var_os("THROTTLE_BROWSER_PROBE_ROOT") else {
                return;
            };
            let root = PathBuf::from(root);
            let case = std::env::var("THROTTLE_BROWSER_PROBE_CASE").unwrap();
            let sabotage = std::env::var("THROTTLE_BROWSER_PROBE_SABOTAGE").unwrap();
            let expected = matches!(case.as_str(), "desktop" | "wayland" | "hold");
            let launched = if sabotage == "stdio" || sabotage == "policy" || sabotage == "blocking"
            {
                let mut command = browser_command("xdg-open", URL);
                if sabotage == "stdio" {
                    command
                        .stdin(Stdio::inherit())
                        .stdout(Stdio::inherit())
                        .stderr(Stdio::inherit());
                }
                let mut child = command.spawn().unwrap();
                if sabotage == "blocking" {
                    child.wait().unwrap();
                } else {
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                }
                true
            } else {
                open_browser(URL)
            };
            assert_eq!(
                launched, expected,
                "headless/manual/SSH policy must refuse auto-launch"
            );
            std::fs::write(root.join("returned"), "").unwrap();
            if launched && case != "hold" {
                assert!(
                    wait_for(&root.join("finished"), Duration::from_secs(3)),
                    "mock never reached its terminal"
                );
            }
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            assert_eq!(
                line.trim(),
                INPUT,
                "opener consumed manual authorization input"
            );
            if launched {
                assert!(wait_for(&root.join("finished"), Duration::from_secs(3)));
            }
            println!("manual-flow-ok");
        }

        #[test]
        fn browser_helper_preserves_manual_input_and_suppresses_remote_terminal_launches() {
            for case in [
                "headless",
                "manual",
                "SSH_CONNECTION",
                "SSH_CLIENT",
                "SSH_TTY",
                "desktop",
                "wayland",
                "missing",
            ] {
                let (output, _, entered, eof) = probe(case, "none");
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(output.status.success(), "{case}: {stdout}\n{stderr}");
                assert!(stdout.contains("manual-flow-ok"));
                assert!(
                    !stdout.contains("COOKIE-UI") && !stderr.contains("COOKIE-UI"),
                    "opener polluted authorization terminal"
                );
                let expected = matches!(case, "desktop" | "wayland");
                assert_eq!(entered, expected, "{case}: unexpected helper launch");
                assert_eq!(
                    eof, expected,
                    "{case}: helper must receive EOF, not authorization input"
                );
            }
        }

        #[test]
        fn browser_helper_returns_before_a_live_opener_is_released() {
            let (output, returned, entered, eof) = probe("hold", "none");
            assert!(output.status.success());
            assert!(entered && eof);
            assert!(returned, "manual prompt progress waited for opener exit");
        }

        #[test]
        fn browser_detectors_go_red_for_stdin_theft_remote_launch_and_synchronous_wait() {
            let (output, _, _, _) = probe("desktop", "stdio");
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr)
                .contains("opener consumed manual authorization input"));
            assert!(String::from_utf8_lossy(&output.stdout).contains("COOKIE-UI"));
            let (output, _, _, _) = probe("headless", "policy");
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr)
                .contains("headless/manual/SSH policy must refuse auto-launch"));
            let (output, returned, entered, eof) = probe("hold", "blocking");
            assert!(output.status.success() && entered && eof);
            assert!(
                !returned,
                "the causal detector accepted a synchronous opener wait"
            );
        }
    }
}
