use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::daemon::install::{shell_quote, under_sh};
use crate::daemon::protocol::{
    SftpEntry, SftpEntryKind, SftpOp, SftpOpResult, SftpTransferKind, SftpTransferSpec,
};

use super::SshConnection;
use super::session::CommandChannel;
use super::sftp::{
    Job, cancelled, download_temp_path, local_size, preserve_mode, remote_basename, remote_join,
    safe_local_name, upload_temp_name,
};

const CHUNK: usize = 32 * 1024;
const MAX_CMD_STDOUT: usize = 16 * 1024 * 1024;
const MAX_CMD_STDERR: usize = 16 * 1024;
const MAX_SCP_LINE: usize = 8 * 1024;

#[cfg(not(test))]
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(not(test))]
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

const PROBE_SENTINEL: &str = "__TTY7_SCP_OK__";
const LINKDIRS_SENTINEL: &str = "__TTY7_LINKDIRS__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StatFlavor {
    /// GNU coreutils and BusyBox `stat -c '%f|%s|%Y'`.
    Gnu,
    /// BSD / macOS `stat -f '%p|%z|%m'`.
    Bsd,
    /// Minimal BusyBox without `stat`; falls back to `ls -l`.
    None,
}

/// Fallback remote file backend for hosts without a working SFTP subsystem
/// (such as embedded Linux devices running Dropbear + BusyBox with only
/// legacy SCP and POSIX shell tools).
pub(super) struct ScpBackend {
    conn: Arc<SshConnection>,
    has_scp: bool,
    stat_flavor: StatFlavor,
}

impl ScpBackend {
    /// Probes whether the remote host accepts SSH `exec` with a POSIX shell,
    /// and detects whether `scp` and `stat` are available.
    pub(super) async fn probe(conn: Arc<SshConnection>) -> Result<Self, String> {
        let cmd = format!(
            "printf '{PROBE_SENTINEL}\\n'; \
             command -v scp >/dev/null 2>&1 && printf 'scp=1\\n' || printf 'scp=0\\n'; \
             if stat -c '%f|%s|%Y' / >/dev/null 2>&1; then printf 'stat=gnu\\n'; \
             elif stat -f '%p|%z|%m' / >/dev/null 2>&1; then printf 'stat=bsd\\n'; \
             else printf 'stat=none\\n'; fi"
        );
        let out = run_cmd_timeout(&conn, &under_sh(&cmd), PROBE_TIMEOUT).await?;
        if out.status != Some(0) {
            return Err(cmd_error(&out, "remote shell probe failed"));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut lines = stdout.lines();
        if lines.next().map(str::trim) != Some(PROBE_SENTINEL) {
            return Err("remote shell probe produced unexpected output".into());
        }
        let mut has_scp = false;
        let mut stat_flavor = StatFlavor::None;
        for line in lines {
            match line.trim() {
                "scp=1" => has_scp = true,
                "scp=0" => has_scp = false,
                "stat=gnu" => stat_flavor = StatFlavor::Gnu,
                "stat=bsd" => stat_flavor = StatFlavor::Bsd,
                "stat=none" => stat_flavor = StatFlavor::None,
                _ => {}
            }
        }
        Ok(Self {
            conn,
            has_scp,
            stat_flavor,
        })
    }

    #[cfg(test)]
    pub(super) fn capabilities(&self) -> (bool, StatFlavor) {
        (self.has_scp, self.stat_flavor)
    }

    pub(super) async fn list_dir(&self, path: &str) -> Result<Vec<SftpEntry>, String> {
        validate_path(path)?;
        let qpath = shell_quote(path);
        match self.stat_flavor {
            StatFlavor::Gnu => {
                let entries = self.list_dir_stat(&qpath, true).await?;
                if let Some(entries) = entries {
                    return Ok(entries);
                }
                self.list_dir_ls(&qpath).await
            }
            StatFlavor::Bsd => {
                let entries = self.list_dir_stat(&qpath, false).await?;
                if let Some(entries) = entries {
                    return Ok(entries);
                }
                self.list_dir_ls(&qpath).await
            }
            StatFlavor::None => self.list_dir_ls(&qpath).await,
        }
    }

    /// Returns `Ok(None)` if `stat` produced no rows at all (e.g. `ARG_MAX`
    /// exceeded on a very large directory), signaling the caller to fall back
    /// to `ls -lna`.
    async fn list_dir_stat(
        &self,
        qpath: &str,
        gnu_hex: bool,
    ) -> Result<Option<Vec<SftpEntry>>, String> {
        let stat_cmd = if gnu_hex {
            "stat -c '%f|%s|%Y|%n' -- .* * 2>/dev/null"
        } else {
            "stat -f '%p|%z|%m|%N' -- .* * 2>/dev/null"
        };
        let cmd = format!(
            "cd -- {qpath} || exit 1; \
             [ -r . ] || {{ echo 'Permission denied' >&2; exit 1; }}; \
             {stat_cmd}; \
             printf '{LINKDIRS_SENTINEL}\\n'; \
             for f in .* *; do [ -L \"./$f\" ] && [ -d \"./$f\" ] && printf '%s\\n' \"$f\"; done; \
             exit 0"
        );
        let out = self.run_cmd(&cmd).await?;
        if out.status != Some(0) {
            return Err(cmd_error(&out, "list directory failed"));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (stat_part, link_part) = split_sentinel(&stdout, LINKDIRS_SENTINEL);
        let link_dirs: HashSet<&str> = link_part.lines().filter(|l| !l.is_empty()).collect();

        let mut saw_any = false;
        let mut entries = Vec::new();
        for line in stat_part.lines() {
            if line.is_empty() {
                continue;
            }
            if let Some(mut entry) = parse_stat_line(line, gnu_hex) {
                saw_any = true;
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if entry.kind == SftpEntryKind::Symlink && link_dirs.contains(entry.name.as_str()) {
                    entry.target_is_dir = true;
                }
                entries.push(entry);
            }
        }
        if !saw_any {
            return Ok(None);
        }
        Ok(Some(entries))
    }

    async fn list_dir_ls(&self, qpath: &str) -> Result<Vec<SftpEntry>, String> {
        let cmd = format!(
            "cd -- {qpath} || exit 1; \
             [ -r . ] || {{ echo 'Permission denied' >&2; exit 1; }}; \
             LC_ALL=C ls -lna; \
             printf '{LINKDIRS_SENTINEL}\\n'; \
             for f in .* *; do [ -L \"./$f\" ] && [ -d \"./$f\" ] && printf '%s\\n' \"$f\"; done; \
             exit 0"
        );
        let out = self.run_cmd(&cmd).await?;
        if out.status != Some(0) {
            return Err(cmd_error(&out, "list directory failed"));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (ls_part, link_part) = split_sentinel(&stdout, LINKDIRS_SENTINEL);
        let link_dirs: HashSet<&str> = link_part.lines().filter(|l| !l.is_empty()).collect();

        let mut entries = Vec::new();
        for line in ls_part.lines() {
            if let Some(mut entry) = parse_ls_line(line) {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if entry.kind == SftpEntryKind::Symlink && link_dirs.contains(entry.name.as_str()) {
                    entry.target_is_dir = true;
                }
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Follows symlinks, matching SFTP's `SSH_FXP_STAT` (`sftp.metadata`).
    pub(super) async fn stat(&self, path: &str) -> Result<SftpEntry, String> {
        validate_path(path)?;
        let qpath = shell_quote(path);
        let name = remote_basename(path);
        match self.stat_flavor {
            StatFlavor::Gnu => {
                let cmd = format!("stat -L -c '%f|%s|%Y' -- {qpath}");
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "stat failed"));
                }
                let line = String::from_utf8_lossy(&out.stdout);
                parse_stat_triplet(line.trim(), &name, true)
                    .ok_or_else(|| format!("unexpected stat output: {}", line.trim()))
            }
            StatFlavor::Bsd => {
                let cmd = format!("stat -L -f '%p|%z|%m' -- {qpath}");
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "stat failed"));
                }
                let line = String::from_utf8_lossy(&out.stdout);
                parse_stat_triplet(line.trim(), &name, false)
                    .ok_or_else(|| format!("unexpected stat output: {}", line.trim()))
            }
            StatFlavor::None => {
                let cmd = format!("LC_ALL=C ls -Lldn -- {qpath}");
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "stat failed"));
                }
                let stdout = String::from_utf8_lossy(&out.stdout);
                let mut entry = stdout
                    .lines()
                    .find_map(parse_ls_line)
                    .ok_or_else(|| format!("unexpected ls output: {}", stdout.trim()))?;
                entry.name = name;
                Ok(entry)
            }
        }
    }

    pub(super) async fn put_bytes(
        &self,
        path: &str,
        bytes: &[u8],
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> Result<(), String> {
        validate_path(path)?;
        let mut cursor = std::io::Cursor::new(bytes);
        let mut written = 0u64;
        let mut report = |n: u64| {
            written = written.saturating_add(n);
            on_progress(written);
        };
        if self.can_scp_path(path) {
            scp_upload_from(
                &self.conn,
                path,
                0o644,
                bytes.len() as u64,
                &mut cursor,
                &mut report,
                || false,
            )
            .await
        } else {
            cat_upload_from(&self.conn, path, &mut cursor, &mut report, || false).await
        }
    }

    pub(super) async fn run_op(&self, op: &SftpOp) -> Result<SftpOpResult, String> {
        Ok(match op {
            SftpOp::Stat { path } => SftpOpResult::Stat(self.stat(path).await?),
            SftpOp::Mkdir { path } => {
                validate_path(path)?;
                let out = self.run_cmd(&format!("mkdir -- {}", shell_quote(path))).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "mkdir failed"));
                }
                SftpOpResult::Done
            }
            SftpOp::CreateFile { path } => {
                validate_path(path)?;
                let qpath = shell_quote(path);
                let out = self.run_cmd(&format!("(set -C; : > {qpath})")).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "create file failed"));
                }
                SftpOpResult::Done
            }
            SftpOp::RemoveFile { path } => {
                validate_path(path)?;
                let out = self.run_cmd(&format!("rm -- {}", shell_quote(path))).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "remove file failed"));
                }
                SftpOpResult::Done
            }
            SftpOp::RemoveDir { path } => {
                validate_path(path)?;
                if path.trim_end_matches('/').is_empty() {
                    return Err("cannot remove root directory".into());
                }
                let qpath = shell_quote(path);
                let cmd = format!(
                    "[ -d {qpath} ] || {{ echo 'Not a directory' >&2; exit 1; }}; \
                     rm -rf -- {qpath}"
                );
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "remove directory failed"));
                }
                SftpOpResult::Done
            }
            SftpOp::Rename { from, to } => {
                validate_path(from)?;
                validate_path(to)?;
                let qfrom = shell_quote(from);
                let qto = shell_quote(to);
                let cmd = format!(
                    "[ ! -d {qto} ] || {{ echo 'target is a directory' >&2; exit 1; }}; \
                     mv -- {qfrom} {qto}"
                );
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(format!("rename failed: {}", cmd_error(&out, "mv failed")));
                }
                SftpOpResult::Done
            }
            SftpOp::Chmod { path, mode } => {
                validate_path(path)?;
                let cmd = format!("chmod {:o} -- {}", mode & 0o7777, shell_quote(path));
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "chmod failed"));
                }
                SftpOpResult::Done
            }
            SftpOp::Readlink { path } => {
                validate_path(path)?;
                let out = self
                    .run_cmd(&format!("readlink -- {}", shell_quote(path)))
                    .await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "readlink failed"));
                }
                let target = String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                SftpOpResult::Link(target)
            }
            SftpOp::Realpath { path } => {
                validate_path(path)?;
                let cmd = if path == "." {
                    "pwd -P".to_string()
                } else {
                    let qpath = shell_quote(path);
                    format!(
                        "p={qpath}; \
                         if [ -d \"$p\" ]; then cd -- \"$p\" && pwd -P; \
                         else readlink -f -- \"$p\" 2>/dev/null || \
                         {{ d=$(dirname -- \"$p\"); b=$(basename -- \"$p\"); \
                            cd -- \"$d\" && printf '%s/%s\\n' \"$(pwd -P)\" \"$b\"; }}; fi"
                    )
                };
                let out = self.run_cmd(&cmd).await?;
                if out.status != Some(0) {
                    return Err(cmd_error(&out, "realpath failed"));
                }
                let resolved = String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                if resolved.is_empty() {
                    return Err("realpath returned empty path".into());
                }
                SftpOpResult::Link(resolved)
            }
            SftpOp::ReadFile { path, max_bytes } => {
                let entry = self.stat(path).await?;
                if entry.kind == SftpEntryKind::Dir {
                    return Err("is a directory".to_string());
                }
                if entry.size > *max_bytes {
                    return Err(format!(
                        "file is {} bytes, larger than the {max_bytes}-byte limit",
                        entry.size
                    ));
                }
                let mut bytes = Vec::with_capacity(entry.size.min(*max_bytes) as usize);
                // Pseudo-files under /proc or /sys report size 0 in stat while
                // still yielding content on read; `cat` handles both those and
                // truly empty files cleanly.
                if self.can_scp_path(path) && entry.size > 0 {
                    scp_download_to(
                        &self.conn,
                        path,
                        &mut bytes,
                        Some(*max_bytes),
                        &mut |_| {},
                        || false,
                    )
                    .await?;
                } else {
                    cat_download_to(
                        &self.conn,
                        path,
                        &mut bytes,
                        Some(*max_bytes),
                        &mut |_| {},
                        || false,
                    )
                    .await?;
                }
                SftpOpResult::File { entry, bytes }
            }
            SftpOp::WriteFile { path, bytes } => {
                validate_path(path)?;
                let mut cursor = std::io::Cursor::new(bytes.as_slice());
                if self.can_scp_path(path) {
                    let mode = self
                        .stat(path)
                        .await
                        .ok()
                        .map(|e| e.permissions & 0o7777)
                        .filter(|m| *m != 0)
                        .unwrap_or(0o644);
                    scp_upload_from(
                        &self.conn,
                        path,
                        mode,
                        bytes.len() as u64,
                        &mut cursor,
                        &mut |_| {},
                        || false,
                    )
                    .await?;
                } else {
                    cat_upload_from(&self.conn, path, &mut cursor, &mut |_| {}, || false).await?;
                }
                let entry = self
                    .stat(path)
                    .await
                    .map_err(|e| format!("written, but stat after failed: {e}"))?;
                SftpOpResult::Stat(entry)
            }
        })
    }

    pub(super) async fn run_transfer(&self, spec: SftpTransferSpec, job: Arc<Job>) {
        let result = match spec.kind {
            SftpTransferKind::Download => self.download(&spec, &job).await,
            SftpTransferKind::Upload => self.upload(&spec, &job).await,
        };
        match result {
            Ok(()) => job.finish(),
            Err(_) if job.is_cancelled() => job.mark_cancelled(),
            Err(e) => job.fail(e),
        }
    }

    async fn download(&self, spec: &SftpTransferSpec, job: &Job) -> Result<(), String> {
        let total = self.remote_size(&spec.remote, spec.recursive, job).await?;
        job.set_total(total);

        let root = self.stat(&spec.remote).await?;
        let mut stack = vec![(spec.remote.clone(), spec.local.clone(), root)];
        while let Some((rpath, lpath, entry)) = stack.pop() {
            if job.is_cancelled() {
                return Err(cancelled());
            }
            if entry.kind == SftpEntryKind::Dir {
                if !spec.recursive {
                    return Err("remote path is a directory (enable recursive)".to_string());
                }
                tokio::fs::create_dir_all(&lpath)
                    .await
                    .map_err(|e| format!("create local dir: {e}"))?;
                let children = self.list_dir(&rpath).await?;
                for child in children {
                    if !safe_local_name(&child.name) {
                        log::warn!(
                            "scp download: skipping remote entry with unsafe name {:?} under {rpath}",
                            child.name
                        );
                        continue;
                    }
                    if child.kind == SftpEntryKind::Symlink {
                        log::debug!(
                            "scp download: skipping symlink {:?} under {rpath}",
                            child.name
                        );
                        continue;
                    }
                    let next_rpath = remote_join(&rpath, &child.name);
                    let next_lpath = lpath.join(&child.name);
                    stack.push((next_rpath, next_lpath, child));
                }
            } else {
                let mode = (entry.permissions != 0).then_some(entry.permissions);
                self.download_file(&rpath, &lpath, mode, job).await?;
            }
        }
        Ok(())
    }

    async fn download_file(
        &self,
        rpath: &str,
        lpath: &Path,
        mode: Option<u32>,
        job: &Job,
    ) -> Result<(), String> {
        job.set_current(rpath.to_string());
        if let Some(parent) = lpath.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let temp = download_temp_path(lpath);
        let result: Result<Option<u32>, String> = async {
            let mut local = tokio::fs::File::create(&temp)
                .await
                .map_err(|e| format!("create {}: {e}", temp.display()))?;
            let mut on_bytes = |n: u64| job.add_bytes(n);
            let scp_mode = if self.can_scp_path(rpath) {
                scp_download_to(
                    &self.conn,
                    rpath,
                    &mut local,
                    None,
                    &mut on_bytes,
                    || job.is_cancelled(),
                )
                .await?
            } else {
                cat_download_to(
                    &self.conn,
                    rpath,
                    &mut local,
                    None,
                    &mut on_bytes,
                    || job.is_cancelled(),
                )
                .await?;
                None
            };
            local
                .flush()
                .await
                .map_err(|e| format!("write local: {e}"))?;
            Ok(scp_mode)
        }
        .await;

        let scp_mode = match result {
            Ok(m) => m,
            Err(e) => {
                let _ = tokio::fs::remove_file(&temp).await;
                return Err(e);
            }
        };
        if let Err(e) = tokio::fs::rename(&temp, lpath).await {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(format!("rename into {}: {e}", lpath.display()));
        }
        preserve_mode(lpath, mode.or(scp_mode));
        Ok(())
    }

    async fn upload(&self, spec: &SftpTransferSpec, job: &Job) -> Result<(), String> {
        let total = local_size(&spec.local, spec.recursive, job).await?;
        job.set_total(total);

        let root_is_dir = tokio::fs::metadata(&spec.local)
            .await
            .map_err(|e| format!("stat {}: {e}", spec.local.display()))?
            .is_dir();
        let mut stack = vec![(spec.local.clone(), spec.remote.clone(), root_is_dir)];
        while let Some((lpath, rpath, is_dir)) = stack.pop() {
            if job.is_cancelled() {
                return Err(cancelled());
            }
            if is_dir {
                if !spec.recursive {
                    return Err("local path is a directory (enable recursive)".to_string());
                }
                let _ = self
                    .run_cmd(&format!("mkdir -p -- {}", shell_quote(&rpath)))
                    .await;
                let mut read_dir = tokio::fs::read_dir(&lpath)
                    .await
                    .map_err(|e| format!("read local dir: {e}"))?;
                while let Some(child) = read_dir
                    .next_entry()
                    .await
                    .map_err(|e| format!("read local dir: {e}"))?
                {
                    let ftype = child
                        .file_type()
                        .await
                        .map_err(|e| format!("stat {}: {e}", child.path().display()))?;
                    if ftype.is_symlink() {
                        log::debug!("scp upload: skipping symlink {}", child.path().display());
                        continue;
                    }
                    let name = child.file_name().to_string_lossy().to_string();
                    stack.push((child.path(), remote_join(&rpath, &name), ftype.is_dir()));
                }
            } else {
                self.upload_file(&lpath, &rpath, job).await?;
            }
        }
        Ok(())
    }

    async fn upload_file(&self, lpath: &Path, rpath: &str, job: &Job) -> Result<(), String> {
        validate_path(rpath)?;
        job.set_current(rpath.to_string());
        let temp = upload_temp_name(rpath);
        let meta = tokio::fs::metadata(lpath)
            .await
            .map_err(|e| format!("stat {}: {e}", lpath.display()))?;
        let size = meta.len();
        let mode = local_file_mode(&meta);
        let mut local = tokio::fs::File::open(lpath)
            .await
            .map_err(|e| format!("open {}: {e}", lpath.display()))?;
        let mut on_bytes = |n: u64| job.add_bytes(n);
        let result = if self.can_scp_path(&temp) {
            scp_upload_from(
                &self.conn,
                &temp,
                mode,
                size,
                &mut local,
                &mut on_bytes,
                || job.is_cancelled(),
            )
            .await
        } else {
            cat_upload_from(
                &self.conn,
                &temp,
                &mut local,
                &mut on_bytes,
                || job.is_cancelled(),
            )
            .await
        };

        if let Err(e) = result {
            let _ = self
                .run_cmd(&format!("rm -f -- {}", shell_quote(&temp)))
                .await;
            return Err(e);
        }
        let mv_cmd = format!("mv -f -- {} {}", shell_quote(&temp), shell_quote(rpath));
        match self.run_cmd(&mv_cmd).await {
            Ok(out) if out.status == Some(0) => Ok(()),
            Ok(out) => {
                let _ = self
                    .run_cmd(&format!("rm -f -- {}", shell_quote(&temp)))
                    .await;
                Err(format!("rename failed: {}", cmd_error(&out, "mv failed")))
            }
            Err(e) => {
                let _ = self
                    .run_cmd(&format!("rm -f -- {}", shell_quote(&temp)))
                    .await;
                Err(format!("rename failed: {e}"))
            }
        }
    }

    async fn remote_size(&self, root: &str, recursive: bool, job: &Job) -> Result<u64, String> {
        let mut total = 0u64;
        let root_entry = match self.stat(root).await {
            Ok(e) => e,
            Err(_) => return Ok(0),
        };
        let mut stack = vec![(root.to_string(), root_entry)];
        while let Some((path, entry)) = stack.pop() {
            if job.is_cancelled() {
                return Err(cancelled());
            }
            if entry.kind == SftpEntryKind::Dir {
                if !recursive {
                    continue;
                }
                if let Ok(children) = self.list_dir(&path).await {
                    for child in children {
                        if !safe_local_name(&child.name) || child.kind == SftpEntryKind::Symlink {
                            continue;
                        }
                        stack.push((remote_join(&path, &child.name), child));
                    }
                }
            } else {
                total = total.saturating_add(entry.size);
            }
        }
        Ok(total)
    }

    fn can_scp_path(&self, path: &str) -> bool {
        self.has_scp && !path.contains('\n') && !path.contains('\r')
    }

    async fn run_cmd(&self, script: &str) -> Result<CmdOutput, String> {
        run_cmd_timeout(&self.conn, &under_sh(script), COMMAND_TIMEOUT).await
    }
}

struct CmdOutput {
    status: Option<u32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn cmd_error(out: &CmdOutput, fallback: &str) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    if let Some(line) = stderr.lines().map(str::trim).find(|l| !l.is_empty()) {
        return line.to_string();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Some(line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) {
        return line.to_string();
    }
    match out.status {
        Some(code) => format!("{fallback} (exit {code})"),
        None => fallback.to_string(),
    }
}

async fn run_cmd_timeout(
    conn: &Arc<SshConnection>,
    cmd: &str,
    timeout: Duration,
) -> Result<CmdOutput, String> {
    tokio::time::timeout(timeout, run_cmd_inner(conn, cmd))
        .await
        .map_err(|_| format!("remote command timed out after {timeout:?}"))?
}

async fn run_cmd_inner(conn: &Arc<SshConnection>, cmd: &str) -> Result<CmdOutput, String> {
    let mut stream = ExecStream::open(conn, cmd).await?;
    stream.send_eof().await;
    let mut stdout = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = stream.read_into(&mut buf).await?;
        if n == 0 {
            break;
        }
        if stdout.len().saturating_add(n) > MAX_CMD_STDOUT {
            return Err("remote command output exceeded limit".into());
        }
        stdout.extend_from_slice(&buf[..n]);
    }
    let status = stream.wait_exit().await?;
    Ok(CmdOutput {
        status,
        stdout,
        stderr: stream.stderr,
    })
}

/// Streaming wrapper around an SSH `exec` `CommandChannel` that keeps stdout,
/// stderr, and exit status separate while guaranteeing channel close on drop.
struct ExecStream {
    channel: CommandChannel,
    buf: Vec<u8>,
    pos: usize,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    eof: bool,
}

impl ExecStream {
    async fn open(conn: &Arc<SshConnection>, cmd: &str) -> Result<Self, String> {
        let channel = conn
            .open_command_channel()
            .await
            .map_err(|e| format!("I/O: open exec channel failed: {e}"))?;
        channel
            .exec(true, cmd)
            .await
            .map_err(|e| format!("I/O: exec request failed: {e}"))?;

        let mut stream = Self {
            channel,
            buf: Vec::new(),
            pos: 0,
            stderr: Vec::new(),
            exit_status: None,
            eof: false,
        };
        tokio::time::timeout(COMMAND_TIMEOUT, stream.wait_exec_success())
            .await
            .map_err(|_| "Timeout waiting for remote exec reply".to_string())??;
        Ok(stream)
    }

    async fn wait_exec_success(&mut self) -> Result<(), String> {
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(()),
                Some(ChannelMsg::Failure) => {
                    return Err("the server refused to execute a remote command".into());
                }
                Some(ChannelMsg::Data { data }) => self.buf.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, .. }) => self.push_stderr(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    self.exit_status = Some(exit_status);
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    self.eof = true;
                    let err = self.stderr_text();
                    if err.is_empty() {
                        return Err("Unexpected EOF before remote command started".into());
                    }
                    return Err(err);
                }
                Some(_) => {}
            }
        }
    }

    fn push_stderr(&mut self, data: &[u8]) {
        let room = MAX_CMD_STDERR.saturating_sub(self.stderr.len());
        if room > 0 {
            self.stderr.extend_from_slice(&data[..data.len().min(room)]);
        }
    }

    fn stderr_text(&self) -> String {
        let s = String::from_utf8_lossy(&self.stderr);
        s.lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string()
    }

    async fn fill(&mut self) -> Result<bool, String> {
        if self.pos < self.buf.len() {
            return Ok(true);
        }
        self.buf.clear();
        self.pos = 0;
        if self.eof {
            return Ok(false);
        }
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) if !data.is_empty() => {
                    self.buf.extend_from_slice(&data);
                    return Ok(true);
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => self.push_stderr(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    self.exit_status = Some(exit_status);
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    self.eof = true;
                    return Ok(false);
                }
                Some(_) => {}
            }
        }
    }

    async fn read_byte(&mut self) -> Result<Option<u8>, String> {
        if !self.fill().await? {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    async fn read_line(&mut self, max_len: usize) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            match self.read_byte().await? {
                Some(b'\n') => break,
                Some(b) => {
                    if line.len() >= max_len {
                        return Err("remote SCP protocol line exceeded limit".into());
                    }
                    line.push(b);
                }
                None => break,
            }
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    async fn read_into(&mut self, dst: &mut [u8]) -> Result<usize, String> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !self.fill().await? {
            return Ok(0);
        }
        let n = (self.buf.len() - self.pos).min(dst.len());
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        for chunk in data.chunks(CHUNK) {
            self.channel
                .data(chunk)
                .await
                .map_err(|e| format!("I/O: write remote failed: {e}"))?;
        }
        Ok(())
    }

    async fn send_eof(&mut self) {
        let _ = self.channel.eof().await;
    }

    async fn wait_exit(&mut self) -> Result<Option<u32>, String> {
        if self.eof && self.exit_status.is_some() {
            return Ok(self.exit_status);
        }
        let drain = async {
            while let Some(msg) = self.channel.wait().await {
                match msg {
                    ChannelMsg::ExtendedData { data, .. } => self.push_stderr(&data),
                    ChannelMsg::ExitStatus { exit_status } => {
                        self.exit_status = Some(exit_status);
                        if self.eof {
                            break;
                        }
                    }
                    ChannelMsg::Close => {
                        self.eof = true;
                        break;
                    }
                    ChannelMsg::Eof => {
                        self.eof = true;
                        if self.exit_status.is_some() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        };
        let _ = tokio::time::timeout(COMMAND_TIMEOUT, drain).await;
        Ok(self.exit_status)
    }
}

async fn scp_read_ack(stream: &mut ExecStream) -> Result<(), String> {
    match stream.read_byte().await? {
        Some(0) => Ok(()),
        Some(1 | 2) => {
            let msg = stream.read_line(MAX_SCP_LINE).await?;
            let trimmed = msg.trim();
            if trimmed.is_empty() {
                Err("remote scp reported an error".into())
            } else {
                Err(trimmed.to_string())
            }
        }
        Some(other) => {
            let rest = stream.read_line(MAX_SCP_LINE).await.unwrap_or_default();
            Err(format!(
                "unexpected SCP reply: {}{}",
                other as char,
                rest.trim()
            ))
        }
        None => {
            let err = stream.stderr_text();
            if err.is_empty() {
                Err("Unexpected EOF from remote scp".into())
            } else {
                Err(err)
            }
        }
    }
}

async fn scp_download_to<W, F, C>(
    conn: &Arc<SshConnection>,
    rpath: &str,
    writer: &mut W,
    max_bytes: Option<u64>,
    on_bytes: &mut F,
    is_cancelled: C,
) -> Result<Option<u32>, String>
where
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
    C: Fn() -> bool,
{
    let cmd = format!("scp -f -- {}", shell_quote(rpath));
    let mut stream = ExecStream::open(conn, &cmd).await?;
    stream.write_all(&[0u8]).await?;

    let (mode, size) = loop {
        if is_cancelled() {
            return Err(cancelled());
        }
        match stream.read_byte().await? {
            Some(b'T') => {
                let _ = stream.read_line(MAX_SCP_LINE).await?;
                stream.write_all(&[0u8]).await?;
            }
            Some(b'C') => {
                let line = stream.read_line(MAX_SCP_LINE).await?;
                let (mode, size) = parse_scp_c_header(&line)?;
                break (mode, size);
            }
            Some(1 | 2) => {
                let msg = stream.read_line(MAX_SCP_LINE).await?;
                let trimmed = msg.trim();
                return Err(if trimmed.is_empty() {
                    "remote scp download failed".into()
                } else {
                    trimmed.to_string()
                });
            }
            Some(other) => {
                let rest = stream.read_line(MAX_SCP_LINE).await.unwrap_or_default();
                return Err(format!(
                    "unexpected SCP header: {}{}",
                    other as char,
                    rest.trim()
                ));
            }
            None => {
                let err = stream.stderr_text();
                return Err(if err.is_empty() {
                    "Unexpected EOF waiting for SCP header".into()
                } else {
                    err
                });
            }
        }
    };

    if let Some(limit) = max_bytes
        && size > limit
    {
        return Err(format!(
            "file is {size} bytes, larger than the {limit}-byte limit"
        ));
    }

    stream.write_all(&[0u8]).await?;

    let mut remaining = size;
    let mut buf = vec![0u8; CHUNK];
    while remaining > 0 {
        if is_cancelled() {
            return Err(cancelled());
        }
        let want = (remaining as usize).min(buf.len());
        let n = stream.read_into(&mut buf[..want]).await?;
        if n == 0 {
            let err = stream.stderr_text();
            return Err(if err.is_empty() {
                "Unexpected EOF during SCP download".into()
            } else {
                err
            });
        }
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|e| format!("write local: {e}"))?;
        remaining -= n as u64;
        on_bytes(n as u64);
    }

    scp_read_ack(&mut stream).await?;
    stream.write_all(&[0u8]).await?;
    stream.send_eof().await;
    let _ = stream.wait_exit().await;
    Ok(Some(mode))
}

async fn scp_upload_from<R, F, C>(
    conn: &Arc<SshConnection>,
    rpath: &str,
    mode: u32,
    size: u64,
    reader: &mut R,
    on_bytes: &mut F,
    is_cancelled: C,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    F: FnMut(u64),
    C: Fn() -> bool,
{
    let cmd = format!("scp -t -- {}", shell_quote(rpath));
    let mut stream = ExecStream::open(conn, &cmd).await?;
    scp_read_ack(&mut stream).await?;

    let header = format!("C{:04o} {size} {}\n", mode & 0o7777, remote_basename(rpath));
    stream.write_all(header.as_bytes()).await?;
    scp_read_ack(&mut stream).await?;

    let mut remaining = size;
    let mut buf = vec![0u8; CHUNK];
    while remaining > 0 {
        if is_cancelled() {
            return Err(cancelled());
        }
        let want = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .await
            .map_err(|e| format!("{e}"))?;
        if n == 0 {
            return Err("local file shrank during upload".into());
        }
        stream.write_all(&buf[..n]).await?;
        remaining -= n as u64;
        on_bytes(n as u64);
    }

    stream.write_all(&[0u8]).await?;
    scp_read_ack(&mut stream).await?;
    stream.send_eof().await;
    let _ = stream.wait_exit().await;
    Ok(())
}

async fn cat_download_to<W, F, C>(
    conn: &Arc<SshConnection>,
    rpath: &str,
    writer: &mut W,
    max_bytes: Option<u64>,
    on_bytes: &mut F,
    is_cancelled: C,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
    C: Fn() -> bool,
{
    let cmd = under_sh(&format!("cat -- {}", shell_quote(rpath)));
    let mut stream = ExecStream::open(conn, &cmd).await?;
    stream.send_eof().await;

    let mut total = 0u64;
    let mut buf = vec![0u8; CHUNK];
    loop {
        if is_cancelled() {
            return Err(cancelled());
        }
        let n = stream.read_into(&mut buf).await?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if let Some(limit) = max_bytes
            && total > limit
        {
            return Err(format!("file grew past the {limit}-byte limit mid-read"));
        }
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|e| format!("write local: {e}"))?;
        on_bytes(n as u64);
    }

    let status = stream.wait_exit().await?;
    if status != Some(0) {
        let err = stream.stderr_text();
        return Err(if err.is_empty() {
            format!("remote read failed (exit {:?})", status)
        } else {
            err
        });
    }
    Ok(())
}

async fn cat_upload_from<R, F, C>(
    conn: &Arc<SshConnection>,
    rpath: &str,
    reader: &mut R,
    on_bytes: &mut F,
    is_cancelled: C,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    F: FnMut(u64),
    C: Fn() -> bool,
{
    let cmd = under_sh(&format!("cat > {}", shell_quote(rpath)));
    let mut stream = ExecStream::open(conn, &cmd).await?;

    let mut buf = vec![0u8; CHUNK];
    loop {
        if is_cancelled() {
            return Err(cancelled());
        }
        let n = reader.read(&mut buf).await.map_err(|e| format!("{e}"))?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n]).await?;
        on_bytes(n as u64);
    }

    stream.send_eof().await;
    let status = stream.wait_exit().await?;
    if status != Some(0) {
        let err = stream.stderr_text();
        return Err(if err.is_empty() {
            format!("remote write failed (exit {:?})", status)
        } else {
            err
        });
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), String> {
    if path.contains('\0') {
        return Err("path contains NUL byte".into());
    }
    Ok(())
}

fn split_sentinel<'a>(text: &'a str, sentinel: &str) -> (&'a str, &'a str) {
    let needle = format!("{sentinel}\n");
    if let Some(idx) = text.find(&needle) {
        (&text[..idx], &text[idx + needle.len()..])
    } else if let Some(stripped) = text.strip_suffix(sentinel) {
        (stripped, "")
    } else {
        (text, "")
    }
}

fn classify_mode(mode: u32) -> SftpEntryKind {
    match mode & 0o170000 {
        0o120000 => SftpEntryKind::Symlink,
        0o040000 => SftpEntryKind::Dir,
        _ => SftpEntryKind::File,
    }
}

fn parse_mode(raw: &str, hex: bool) -> Option<u32> {
    u32::from_str_radix(raw.trim(), if hex { 16 } else { 8 }).ok()
}

fn parse_stat_triplet(line: &str, name: &str, hex_mode: bool) -> Option<SftpEntry> {
    let mut parts = line.split('|');
    let mode = parse_mode(parts.next()?, hex_mode)?;
    let size = parts.next()?.trim().parse::<u64>().ok()?;
    let mtime = parts.next()?.trim().parse::<i64>().ok()?.max(0) as u64;
    Some(SftpEntry {
        name: name.to_string(),
        kind: classify_mode(mode),
        size,
        mtime,
        permissions: mode,
        target_is_dir: false,
    })
}

fn parse_stat_line(line: &str, hex_mode: bool) -> Option<SftpEntry> {
    let mut parts = line.splitn(4, '|');
    let mode = parse_mode(parts.next()?, hex_mode)?;
    let size = parts.next()?.trim().parse::<u64>().ok()?;
    let mtime = parts.next()?.trim().parse::<i64>().ok()?.max(0) as u64;
    let name = parts.next()?;
    if name.is_empty() {
        return None;
    }
    Some(SftpEntry {
        name: name.to_string(),
        kind: classify_mode(mode),
        size,
        mtime,
        permissions: mode,
        target_is_dir: false,
    })
}

fn parse_scp_c_header(rest: &str) -> Result<(u32, u64), String> {
    let mut parts = rest.splitn(3, ' ');
    let mode_str = parts
        .next()
        .ok_or_else(|| format!("malformed SCP header: C{rest}"))?;
    let size_str = parts
        .next()
        .ok_or_else(|| format!("malformed SCP header: C{rest}"))?;
    let _name = parts
        .next()
        .ok_or_else(|| format!("malformed SCP header: C{rest}"))?;
    let mode = u32::from_str_radix(mode_str, 8)
        .map_err(|_| format!("invalid SCP mode in header: C{rest}"))?;
    let size = size_str
        .parse::<u64>()
        .map_err(|_| format!("invalid SCP size in header: C{rest}"))?;
    Ok((mode, size))
}

fn parse_ls_mode(token: &str) -> Option<(SftpEntryKind, u32)> {
    let bytes = token.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let (kind, type_bits) = match bytes[0] {
        b'd' => (SftpEntryKind::Dir, 0o040000),
        b'l' => (SftpEntryKind::Symlink, 0o120000),
        b'-' | b'c' | b'b' | b'p' | b's' => (SftpEntryKind::File, 0o100000),
        _ => return None,
    };
    let mut perms = type_bits;
    if bytes[1] == b'r' {
        perms |= 0o400;
    }
    if bytes[2] == b'w' {
        perms |= 0o200;
    }
    match bytes[3] {
        b'x' => perms |= 0o100,
        b's' => perms |= 0o4100,
        b'S' => perms |= 0o4000,
        _ => {}
    }
    if bytes[4] == b'r' {
        perms |= 0o040;
    }
    if bytes[5] == b'w' {
        perms |= 0o020;
    }
    match bytes[6] {
        b'x' => perms |= 0o010,
        b's' => perms |= 0o2010,
        b'S' => perms |= 0o2000,
        _ => {}
    }
    if bytes[7] == b'r' {
        perms |= 0o004;
    }
    if bytes[8] == b'w' {
        perms |= 0o002;
    }
    match bytes[9] {
        b'x' => perms |= 0o001,
        b't' => perms |= 0o1001,
        b'T' => perms |= 0o1000,
        _ => {}
    }
    Some((kind, perms))
}

/// Parses one row of `LC_ALL=C ls -lna` or `LC_ALL=C ls -Lldn`.
fn parse_ls_line(line: &str) -> Option<SftpEntry> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.starts_with("total ") {
        return None;
    }
    let mut cursor = trimmed;
    let mode_tok = take_token(&mut cursor)?;
    let (kind, permissions) = parse_ls_mode(mode_tok)?;
    let _links = take_token(&mut cursor)?;
    let _uid = take_token(&mut cursor)?;
    let _gid = take_token(&mut cursor)?;

    let size_tok = take_token(&mut cursor)?;
    let size = if size_tok.ends_with(',') {
        // Device node (`major, minor`) in /dev.
        let _minor = take_token(&mut cursor)?;
        0
    } else {
        size_tok.parse::<u64>().ok()?
    };

    // Date field: either ISO (`2026-12-18 16:56[:08] [+0800]`) or POSIX
    // (`Dec 18 16:56` / `Sep  5  2025`).
    let d1 = take_token(&mut cursor)?;
    if looks_like_iso_date(d1) {
        let _time = take_token(&mut cursor)?;
        if peek_token(cursor).is_some_and(looks_like_tz_offset) {
            let _tz = take_token(&mut cursor)?;
        }
    } else {
        let _day = take_token(&mut cursor)?;
        let _year_or_time = take_token(&mut cursor)?;
    }

    // Exactly one separator space precedes the filename after the date token;
    // any further leading spaces are part of the filename itself.
    let raw_name = cursor.strip_prefix(' ').unwrap_or(cursor);
    if raw_name.is_empty() {
        return None;
    }
    let name = if kind == SftpEntryKind::Symlink {
        raw_name
            .split_once(" -> ")
            .map(|(n, _)| n)
            .unwrap_or(raw_name)
    } else {
        raw_name
    };
    if name.is_empty() {
        return None;
    }
    Some(SftpEntry {
        name: name.to_string(),
        kind,
        size,
        mtime: 0,
        permissions,
        target_is_dir: false,
    })
}

fn take_token<'a>(s: &mut &'a str) -> Option<&'a str> {
    let trimmed = s.trim_start_matches(' ');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(' ') {
        Some(idx) => {
            let tok = &trimmed[..idx];
            *s = &trimmed[idx..];
            Some(tok)
        }
        None => {
            *s = "";
            Some(trimmed)
        }
    }
}

fn peek_token(s: &str) -> Option<&str> {
    let trimmed = s.trim_start_matches(' ');
    if trimmed.is_empty() {
        return None;
    }
    Some(match trimmed.find(' ') {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    })
}

fn looks_like_iso_date(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn looks_like_tz_offset(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 5 && (b[0] == b'+' || b[0] == b'-') && b[1..].iter().all(u8::is_ascii_digit)
}

#[cfg(unix)]
fn local_file_mode(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let bits = meta.permissions().mode() & 0o777;
    if bits == 0 { 0o644 } else { bits }
}

#[cfg(not(unix))]
fn local_file_mode(_meta: &std::fs::Metadata) -> u32 {
    0o644
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stat_line_handles_gnu_hex_and_pipes_in_name() {
        let e = parse_stat_line("81a4|3362|1785979524|a|b c.txt", true).expect("parse");
        assert_eq!(e.name, "a|b c.txt");
        assert_eq!(e.kind, SftpEntryKind::File);
        assert_eq!(e.size, 3362);
        assert_eq!(e.mtime, 1_785_979_524);
        assert_eq!(e.permissions, 0o100644);

        let dir = parse_stat_line("41ed|4096|1700000000|sub dir", true).expect("dir");
        assert_eq!(dir.kind, SftpEntryKind::Dir);
        assert_eq!(dir.permissions, 0o040755);

        let link = parse_stat_line("a1ff|12|1700000000|ln", true).expect("link");
        assert_eq!(link.kind, SftpEntryKind::Symlink);
    }

    #[test]
    fn parse_stat_line_handles_bsd_octal() {
        let e = parse_stat_line("100755|512|1700000000|run.sh", false).expect("bsd");
        assert_eq!(e.kind, SftpEntryKind::File);
        assert_eq!(e.permissions, 0o100755);
        assert_eq!(e.size, 512);
    }

    #[test]
    fn parse_ls_line_handles_posix_iso_symlinks_and_devices() {
        assert!(parse_ls_line("total 48").is_none());

        let file =
            parse_ls_line("-rw-r--r--    1 1000     1000         1234 Dec 18 16:56 hello world.txt")
                .expect("posix file");
        assert_eq!(file.name, "hello world.txt");
        assert_eq!(file.kind, SftpEntryKind::File);
        assert_eq!(file.size, 1234);
        assert_eq!(file.permissions, 0o100644);

        let dir = parse_ls_line("drwxr-xr-x 2 0 0 4096 2026-12-18 16:56:08 +0800 sub dir")
            .expect("iso dir");
        assert_eq!(dir.name, "sub dir");
        assert_eq!(dir.kind, SftpEntryKind::Dir);
        assert_eq!(dir.permissions, 0o040755);

        let link = parse_ls_line(
            "lrwxrwxrwx    1 0        0              12 Sep  5  2025 my link -> /tmp/target dir",
        )
        .expect("symlink");
        assert_eq!(link.name, "my link");
        assert_eq!(link.kind, SftpEntryKind::Symlink);

        let dev = parse_ls_line("crw-rw-rw-    1 0        0          1,   3 Jan  1  1970 null")
            .expect("dev");
        assert_eq!(dev.name, "null");
        assert_eq!(dev.kind, SftpEntryKind::File);
        assert_eq!(dev.size, 0);
        assert_eq!(dev.permissions, 0o100666);

        let sticky = parse_ls_line("drwxrwxrwt 2 0 0 4096 Jan  1  2025 tmp").expect("sticky");
        assert_eq!(sticky.permissions, 0o041777);
    }

    #[test]
    fn parse_scp_c_header_handles_spaces_in_filename() {
        let (mode, size) = parse_scp_c_header("0644 24 hello world.txt").expect("valid");
        assert_eq!(mode, 0o644);
        assert_eq!(size, 24);
        assert!(parse_scp_c_header("bad").is_err());
        assert!(parse_scp_c_header("0999 10 a").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn minimal_shell_backend_without_scp_or_stat_works_via_ls_and_cat() {
        use super::super::test_support::{Exec, FakeSshd, Subsystem};

        let sshd = FakeSshd::with_exec_and_subsystem(Exec::Shell, Subsystem::Exits).await;
        let backend = ScpBackend {
            conn: sshd.conn.clone(),
            has_scp: false,
            stat_flavor: StatFlavor::None,
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().to_string_lossy().to_string();
        let file = remote_join(&root, "note file.txt");
        let body = b"minimal busybox content\n\x00end".to_vec();

        backend
            .put_bytes(&file, &body, &|_| {})
            .await
            .expect("cat put_bytes");

        let st = backend.stat(&file).await.expect("ls stat");
        assert_eq!(st.kind, SftpEntryKind::File);
        assert_eq!(st.size, body.len() as u64);

        let entries = backend.list_dir(&root).await.expect("ls list_dir");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "note file.txt");
        assert_eq!(entries[0].size, body.len() as u64);

        match backend
            .run_op(&SftpOp::ReadFile {
                path: file.clone(),
                max_bytes: 1024,
            })
            .await
            .expect("cat read")
        {
            SftpOpResult::File { bytes, .. } => assert_eq!(bytes, body),
            other => panic!("unexpected read reply: {other:?}"),
        }
    }
}
