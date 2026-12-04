//! LOCAL FORK (FastRDServer 1.8.0, D11): encrypted backups.
//!
//! `FastRDServer-utils backup` (run as `fastrd`, daily from a systemd timer):
//!
//! 1. `VACUUM INTO` a consistent copy of the database (safe while the server runs);
//! 2. adds the server key pair, `release.pub`, `.env`, the TLS files and every
//!    release's manifest + signature (not the packages: keep those in your own
//!    release archive and re-publish from there);
//! 3. `tar czf - | age -R <recipients>`: only the age *public* key is on the
//!    server, the identity stays offline, so a stolen backup is useless
//!    without it. Since D19 the database holds only hashes of
//!    API tokens;
//! 4. keeps the newest `keep` files.
//!
//! Plaintext only ever exists in a 0700 staging directory that is removed on
//! every exit path. The finished file is written to a temporary name and renamed.

use crate::database::Database;
use hbb_common::{bail, log, ResultType};
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const FILE_PREFIX: &str = "fastrd-backup-";
pub const FILE_SUFFIX: &str = ".tar.gz.age";
pub const DEFAULT_KEEP: usize = 14;

pub struct Opts {
    /// The data directory (database, keys, releases/).
    pub data: PathBuf,
    /// TLS directory to include, when present.
    pub tls: Option<PathBuf>,
    pub out: PathBuf,
    /// age recipients file (`age1...` lines).
    pub recipients: PathBuf,
    pub keep: usize,
    /// The `age` binary.
    pub age: PathBuf,
}

/// Removes the staging directory however `run` exits.
struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::error!("backup: could not remove staging {}: {e}", self.0.display());
            }
        }
    }
}

/// Recipients must be age public keys; an identity in that file would mean
/// the decryption key sits next to the backups.
pub fn check_recipients(p: &Path) -> ResultType<usize> {
    let raw = match std::fs::read_to_string(p) {
        Ok(s) => s,
        Err(e) => bail!("cannot read age recipients {}: {e}", p.display()),
    };
    if raw.contains("AGE-SECRET-KEY-") {
        bail!("{} contains an age SECRET key; it must hold only public keys (age1...)", p.display());
    }
    let n = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| l.starts_with("age1"))
        .count();
    let bad = raw
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("age1"));
    if bad {
        bail!("{}: every non-comment line must be an age public key (age1...)", p.display());
    }
    if n == 0 {
        bail!("{} has no age public key; refusing to write an unencrypted backup", p.display());
    }
    Ok(n)
}

fn copy_into(src: &Path, dst_dir: &Path) -> ResultType<bool> {
    let md = match std::fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    if !md.file_type().is_file() {
        return Ok(false);
    }
    std::fs::create_dir_all(dst_dir)?;
    let name = src.file_name().unwrap_or_default();
    std::fs::copy(src, dst_dir.join(name))?;
    Ok(true)
}

async fn counts(db: &Database) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for t in ["user", "user_token", "peer", "fast_update_status", "fast_release", "audit_conn", "audit_file", "audit_alarm"] {
        let q = format!("select count(*) from {t}");
        let n = db
            .with_conn(|mut c| async move {
                let r: (i64,) = sqlx::query_as(&q).fetch_one(std::ops::DerefMut::deref_mut(&mut c)).await?;
                Ok(r.0)
            })
            .await
            .unwrap_or(-1);
        out.push((t.to_owned(), n));
    }
    out
}

/// Makes one backup; returns its path.
pub async fn run(db: &Database, o: &Opts) -> ResultType<PathBuf> {
    let n_rcpt = check_recipients(&o.recipients)?;
    if !o.age.is_file() {
        bail!("age not found at {} (apt install age)", o.age.display());
    }
    if !o.out.is_dir() {
        std::fs::create_dir_all(&o.out)?;
        std::fs::set_permissions(&o.out, std::fs::Permissions::from_mode(0o755))?;
    }
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let staging = Staging(o.out.join(format!(".staging-{ts}-{}", std::process::id())));
    std::fs::create_dir(&staging.0)?;
    std::fs::set_permissions(&staging.0, std::fs::Permissions::from_mode(0o700))?;
    let st = staging.0.clone();

    // 1. Consistent database copy. The path is bound, never interpolated.
    let db_copy = st.join("db_v2.sqlite3");
    let dest = db_copy.to_string_lossy().into_owned();
    db.with_conn(|mut c| async move {
        sqlx::query("VACUUM INTO ?")
            .bind(dest)
            .execute(std::ops::DerefMut::deref_mut(&mut c))
            .await?;
        Ok(())
    })
    .await?;

    // 2. Keys, settings, TLS, release manifests.
    let mut files = vec!["db_v2.sqlite3".to_owned()];
    for f in ["id_ed25519", "id_ed25519.pub", "release.pub", ".env"] {
        if copy_into(&o.data.join(f), &st)? {
            files.push(f.to_owned());
        }
    }
    if let Some(tls) = &o.tls {
        if let Ok(rd) = std::fs::read_dir(tls) {
            for e in rd.flatten() {
                if copy_into(&e.path(), &st.join("tls"))? {
                    files.push(format!("tls/{}", e.file_name().to_string_lossy()));
                }
            }
        }
    }
    let rel = o.data.join("releases");
    let mut manifests = 0;
    if let Ok(plats) = std::fs::read_dir(&rel) {
        for p in plats.flatten().filter(|e| e.path().is_dir()) {
            if let Ok(builds) = std::fs::read_dir(p.path()) {
                for b in builds.flatten().filter(|e| e.path().is_dir()) {
                    let to = st.join("releases").join(p.file_name()).join(b.file_name());
                    for f in ["manifest.json", "manifest.sig"] {
                        if copy_into(&b.path().join(f), &to)? {
                            manifests += 1;
                        }
                    }
                }
            }
        }
    }

    // Manifest of the backup itself, for the restore drill.
    let schema = crate::database::SCHEMA_VERSION;
    let mut info = format!(
        "FastRDServer backup\ncreated: {}\nserver version: {}\nschema version: {schema}\nfiles: {}\nrelease manifests: {manifests}\nrows:\n",
        chrono::Local::now().to_rfc3339(),
        crate::version::VERSION,
        files.join(", "),
    );
    for (t, n) in counts(db).await {
        info.push_str(&format!("  {t}: {n}\n"));
    }
    std::fs::write(st.join("BACKUP-INFO.txt"), &info)?;

    // 3. tar | age, into a temporary name.
    let name = format!("{FILE_PREFIX}{ts}{FILE_SUFFIX}");
    let tmp = o.out.join(format!(".{name}.part"));
    let _ = std::fs::remove_file(&tmp);
    let mut tar = Command::new("tar")
        .arg("-C")
        .arg(&st)
        .args(["-czf", "-", "."])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let tar_out = tar.stdout.take().expect("piped");
    let age_st = Command::new(&o.age)
        .arg("-R")
        .arg(&o.recipients)
        .arg("-o")
        .arg(&tmp)
        .stdin(Stdio::from(tar_out))
        .stderr(Stdio::inherit())
        .status()?;
    let tar_st = tar.wait()?;
    if !tar_st.success() || !age_st.success() {
        let _ = std::fs::remove_file(&tmp);
        bail!("backup failed (tar {tar_st}, age {age_st})");
    }
    let md = std::fs::metadata(&tmp)?;
    if md.len() == 0 {
        let _ = std::fs::remove_file(&tmp);
        bail!("backup produced an empty file");
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    let fin = o.out.join(&name);
    std::fs::rename(&tmp, &fin)?;
    drop(staging);

    // 4. Retention.
    let removed = prune(&o.out, o.keep)?;
    log::info!(
        "backup: wrote {} ({} bytes, {n_rcpt} recipient(s), {} files, {manifests} manifests); pruned {removed}",
        fin.display(),
        md.len(),
        files.len()
    );
    let _ = std::io::stdout().flush();
    Ok(fin)
}

/// Deletes all but the newest `keep` backups (names sort by time).
pub fn prune(out: &Path, keep: usize) -> ResultType<usize> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(out)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            n.starts_with(FILE_PREFIX) && n.ends_with(FILE_SUFFIX) && p.is_file()
        })
        .collect();
    v.sort();
    let keep = keep.max(1);
    let mut n = 0;
    if v.len() > keep {
        for p in &v[..v.len() - keep] {
            std::fs::remove_file(p)?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::OpenMode;
    use hbb_common::tokio;

    /// Stand-in for `age -R <file> -o <out>`: copies stdin to <out>, so the
    /// test can look inside the tar.
    fn fake_age(dir: &Path) -> PathBuf {
        let p = dir.join("age");
        std::fs::write(&p, "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift;; esac; shift; done\ncat > \"$out\"\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn recipients_rules() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("r.txt");
        std::fs::write(&f, "# backup key\nage1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n").unwrap();
        assert_eq!(check_recipients(&f).unwrap(), 1);
        std::fs::write(&f, "AGE-SECRET-KEY-1ABC\n").unwrap();
        assert!(check_recipients(&f).unwrap_err().to_string().contains("SECRET"));
        std::fs::write(&f, "# nothing\n").unwrap();
        assert!(check_recipients(&f).is_err());
        std::fs::write(&f, "ssh-ed25519 AAAA\n").unwrap();
        assert!(check_recipients(&f).is_err());
        assert!(check_recipients(&d.path().join("missing")).is_err());
    }

    #[test]
    fn retention() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..5 {
            std::fs::write(d.path().join(format!("{FILE_PREFIX}2026120{i}-033000{FILE_SUFFIX}")), "x").unwrap();
        }
        std::fs::write(d.path().join("other.txt"), "x").unwrap();
        assert_eq!(prune(d.path(), 3).unwrap(), 2);
        let mut left: Vec<String> = std::fs::read_dir(d.path()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left.len(), 4);
        assert!(left.contains(&format!("{FILE_PREFIX}20261204-033000{FILE_SUFFIX}")));
        assert!(!left.contains(&format!("{FILE_PREFIX}20261200-033000{FILE_SUFFIX}")));
    }

    #[hbb_common::tokio::test]
    async fn backup_contents_and_no_plaintext_left() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("data");
        std::fs::create_dir_all(data.join("releases/macos-arm64/86")).unwrap();
        std::fs::write(data.join("releases/macos-arm64/86/manifest.json"), "{}").unwrap();
        std::fs::write(data.join("releases/macos-arm64/86/manifest.sig"), "sig").unwrap();
        std::fs::write(data.join("releases/macos-arm64/86/big.zip"), "package").unwrap();
        std::fs::write(data.join("id_ed25519"), "sk").unwrap();
        std::fs::write(data.join("id_ed25519.pub"), "pk").unwrap();
        let tls = d.path().join("tls");
        std::fs::create_dir_all(&tls).unwrap();
        std::fs::write(tls.join("fullchain.pem"), "cert").unwrap();
        std::fs::write(tls.join("key.pem"), "key").unwrap();
        let rcpt = d.path().join("rcpt.txt");
        std::fs::write(&rcpt, "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n").unwrap();
        let dbp = data.join("db_v2.sqlite3");
        let db = Database::open(dbp.to_str().unwrap(), OpenMode::Create).await.unwrap();
        db.insert_user("alice", "hash", false).await.unwrap();
        let out = d.path().join("backup");
        let o = Opts {
            data: data.clone(),
            tls: Some(tls),
            out: out.clone(),
            recipients: rcpt,
            keep: 2,
            age: fake_age(d.path()),
        };
        let f = run(&db, &o).await.unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o644);
        let list = Command::new("tar").arg("tzf").arg(&f).output().unwrap();
        let list = String::from_utf8_lossy(&list.stdout);
        for want in ["db_v2.sqlite3", "id_ed25519", "id_ed25519.pub", "tls/key.pem", "tls/fullchain.pem",
            "releases/macos-arm64/86/manifest.json", "releases/macos-arm64/86/manifest.sig", "BACKUP-INFO.txt"] {
            assert!(list.lines().any(|l| l.trim_start_matches("./") == want), "{want} missing in:\n{list}");
        }
        assert!(!list.contains("big.zip"), "packages must not be backed up");
        // Only the finished file is left: no staging dir, no .part.
        let names: Vec<String> = std::fs::read_dir(&out).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // The database copy opens and holds the row.
        let x = tempfile::tempdir().unwrap();
        assert!(Command::new("tar").arg("xzf").arg(&f).arg("-C").arg(x.path()).status().unwrap().success());
        let info = std::fs::read_to_string(x.path().join("BACKUP-INFO.txt")).unwrap();
        assert!(info.contains("user: 1"), "{info}");
    }

    #[hbb_common::tokio::test]
    async fn failing_age_leaves_nothing() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let rcpt = d.path().join("rcpt.txt");
        std::fs::write(&rcpt, "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n").unwrap();
        let age = d.path().join("age");
        std::fs::write(&age, "#!/bin/sh\ncat >/dev/null\nexit 3\n").unwrap();
        std::fs::set_permissions(&age, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db = Database::open(data.join("db_v2.sqlite3").to_str().unwrap(), OpenMode::Create).await.unwrap();
        let out = d.path().join("backup");
        let o = Opts { data, tls: None, out: out.clone(), recipients: rcpt, keep: 14, age };
        assert!(run(&db, &o).await.is_err());
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0, "no staging or partial file may remain");
    }
}
