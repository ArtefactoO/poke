#![cfg(unix)]

use std::{env, fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn latest_resolves_once_and_caches_only_verified_versions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = env::join_paths(
        std::iter::once(root.to_path_buf()).chain(env::split_paths(&env::var_os("PATH").unwrap())),
    )
    .unwrap();
    for (name, script) in [
        (
            "uname",
            "#!/bin/sh\ncase \"$1\" in -s) echo Darwin;; -m) echo arm64;; *) exit 99;; esac\n",
        ),
        (
            "curl",
            r#"#!/bin/sh
set -eu
case "$*" in
  '-q -fsSI -o /dev/null -w %{redirect_url} https://github.com/'*/releases/latest)
    printf 'HEAD %s\n' "$7" >> calls
    [ "$RESPONSE" != offline ] || exit 6
    printf '%s' "$RESPONSE"
    ;;
  '-fsSL https://github.com/'*/releases/download/*' -o '*)
    url="$2"
    printf 'GET %s\n' "$url" >> calls
    [ "$RESPONSE" != offline ] || exit 6
    case "${url##*/}" in
      poke-aarch64-apple-darwin.tar.gz)
        printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "${url%/*}" > poke
        tar -czf "$4" poke
        if command -v sha256sum >/dev/null 2>&1; then
          sha256sum "$4" > sum
        else
          shasum -a 256 "$4" > sum
        fi
        ;;
      SHA256SUMS.txt)
        read -r hash file < sum
        [ "$BAD_SUM" != 1 ] || hash=0
        printf '%s  %s\n' "$hash" "${file##*/}" > "$4"
        ;;
      *) exit 99 ;;
    esac
    ;;
  *) exit 99 ;;
esac
"#,
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let run = |repo: &str,
               version: &str,
               response: &str,
               bad_sum: &str,
               expected: Result<&str, &str>,
               calls: &[&str]| {
        fs::write(root.join("calls"), "").unwrap();
        let output = Command::new("sh")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/wrapper/poke"))
            .arg("--version")
            .current_dir(root)
            .env("PATH", &path)
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("POKE_REPO", repo)
            .env("POKE_VERSION", version)
            .env("RESPONSE", response)
            .env("BAD_SUM", bad_sum)
            .output()
            .unwrap();
        match expected {
            Ok(stdout) => {
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(String::from_utf8(output.stdout).unwrap().trim_end(), stdout);
            }
            Err(stderr) => {
                assert_eq!(output.status.code(), Some(1));
                assert!(String::from_utf8_lossy(&output.stderr).contains(stderr));
            }
        }
        let log = fs::read_to_string(root.join("calls")).unwrap();
        assert_eq!(log.lines().collect::<Vec<_>>(), calls);
    };

    let repo = "Owner/poke";
    let releases = "https://github.com/Owner/poke/releases";
    let head = format!("HEAD {releases}/latest");
    for tag in ["v0.1.0", "v0.2.0"] {
        let redirect = format!("{releases}/tag/{tag}");
        let download = format!("{releases}/download/{tag}");
        run(
            repo,
            "latest",
            &redirect,
            "0",
            Ok(download.as_str()),
            &[
                &head,
                &format!("GET {download}/poke-aarch64-apple-darwin.tar.gz"),
                &format!("GET {download}/SHA256SUMS.txt"),
            ],
        );
        run(
            repo,
            "latest",
            &redirect,
            "0",
            Ok(download.as_str()),
            &[&head],
        );
        run(repo, tag, "offline", "0", Ok(download.as_str()), &[]);
        let cache = root.join(format!(
            "cache/poke/Owner__poke/{tag}/aarch64-apple-darwin/poke"
        ));
        assert!(cache.is_file());
    }

    for redirect in [
        "".to_owned(),
        "v0.2.0".to_owned(),
        format!("{releases}/tag/v0.2.0\n{releases}/tag/v0.1.0"),
        format!("{releases}/tag/v0.2.0\n"),
        format!("{releases}/tag/v0.2.0-rc.1"),
        format!("{releases}/tag/v00.2.0"),
        format!("{releases}/tag/v0.2.0?other=yes"),
        "https://github.com/Other/poke/releases/tag/v0.2.0".to_owned(),
        "https://github.com.example/Owner/poke/releases/tag/v0.2.0".to_owned(),
    ] {
        run(
            repo,
            "latest",
            &redirect,
            "0",
            Err("invalid latest release redirect"),
            &[&head],
        );
    }
    run(
        repo,
        "latest",
        "offline",
        "0",
        Err("could not resolve latest release"),
        &[&head],
    );
    run(
        "../poke",
        "latest",
        "offline",
        "0",
        Err("invalid POKE_REPO"),
        &[],
    );

    let other = "https://github.com/Other/poke/releases";
    let download = format!("{other}/download/v0.2.0");
    let redirect = format!("{other}/tag/v0.2.0");
    let calls = [
        &format!("HEAD {other}/latest")[..],
        &format!("GET {download}/poke-aarch64-apple-darwin.tar.gz"),
        &format!("GET {download}/SHA256SUMS.txt"),
    ];
    run(
        "Other/poke",
        "latest",
        &redirect,
        "1",
        Err("checksum mismatch"),
        &calls,
    );
    run(
        "Other/poke",
        "latest",
        &redirect,
        "0",
        Ok(download.as_str()),
        &calls,
    );
    assert!(!root.join("cache/poke/Owner__poke/latest").exists());
    assert!(!root.join("cache/poke/Other__poke/latest").exists());
}
