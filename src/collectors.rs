use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::time::Duration;

use walkdir::WalkDir;

use crate::config::match_simple_pattern;
use crate::model::ProcessInfo;

pub const DEFAULT_REBUILDABLE_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "__pycache__",
    ".gradle",
    "DerivedData",
];

/// Cache names that are also ordinary folder names. Outside a checkout they may simply
/// hold repositories, so discovery looks inside them.
pub const AMBIGUOUS_CACHE_DIRS: &[&str] = &["target", "dist", "build"];

pub fn build_rebuildable_set(extra: &[String]) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = DEFAULT_REBUILDABLE_DIRS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for d in extra {
        if !d.is_empty() {
            set.insert(d.clone());
        }
    }
    set
}

pub fn is_possible_local_config(base: &str, extra_patterns: &[String]) -> bool {
    base.starts_with(".env")
        || base.contains(".local.")
        || base.ends_with(".sqlite")
        || base.ends_with(".sqlite3")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || extra_patterns.iter().any(|p| match_simple_pattern(base, p))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WeightMeasurement {
    pub bytes: u64,
    pub had_inaccessible: bool,
}

/// Measures cache directories in one checkout. `checkouts` are measured on their own, so
/// any that sit below `worktree_root` are left out here.
pub fn measure_rebuildable_weight(
    worktree_root: &Path,
    rebuildable: &BTreeSet<String>,
    checkouts: &BTreeSet<PathBuf>,
) -> WeightMeasurement {
    let mut total: u64 = 0;
    let mut had_inaccessible = false;
    let mut it = WalkDir::new(worktree_root)
        .follow_links(false)
        .same_file_system(true)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                had_inaccessible = true;
                continue;
            }
        };
        if entry.path() == worktree_root {
            continue;
        }
        if entry.path_is_symlink() {
            continue;
        }
        if entry.file_type().is_dir() {
            let name = entry.file_name().to_string_lossy();
            if name == ".git" || checkouts.contains(entry.path()) {
                it.skip_current_dir();
                continue;
            }
            if rebuildable.contains(name.as_ref()) {
                let sub = sum_dir_bytes_no_symlinks(entry.path(), checkouts);
                total = total.saturating_add(sub.bytes);
                had_inaccessible |= sub.had_inaccessible;
                it.skip_current_dir();
            }
        }
    }
    WeightMeasurement {
        bytes: total,
        had_inaccessible,
    }
}

fn sum_dir_bytes_no_symlinks(dir: &Path, checkouts: &BTreeSet<PathBuf>) -> WeightMeasurement {
    let mut sum: u64 = 0;
    let mut had_inaccessible = false;
    for entry_res in WalkDir::new(dir)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(|entry| !checkouts.contains(entry.path()))
    {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                had_inaccessible = true;
                continue;
            }
        };
        if entry.path_is_symlink() || entry.file_type().is_dir() {
            continue;
        }
        match entry.metadata() {
            Ok(meta) if meta.is_file() => {
                sum = sum.saturating_add(meta.len());
            }
            Ok(_) => {}
            Err(_) => {
                had_inaccessible = true;
            }
        }
    }
    WeightMeasurement {
        bytes: sum,
        had_inaccessible,
    }
}

pub fn canonical_path(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Canonicalizes `p` when it exists, or canonicalizes its longest existing ancestor
/// and re-appends the remaining path components. Used for stable identity keys on
/// stale/removed paths (e.g. macOS `/var` -> `/private/var` after `rm -rf`).
pub fn canonical_or_ancestor_path(p: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(p) {
        return canon;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    };
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon_parent) = std::fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                canon_parent.push(part);
            }
            return canon_parent;
        }
        cur = parent;
    }
    abs
}

pub fn is_within_root(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

/// Whether both paths name the same directory. Case-insensitive filesystems keep the
/// caller's spelling when canonicalizing, so compare the files where possible.
pub fn is_same_dir(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
            _ => a == b,
        }
    }
    #[cfg(not(unix))]
    {
        canonical_path(a) == canonical_path(b)
    }
}

/// The innermost checkout containing `cwd`, so nested checkouts do not share a process.
#[cfg(any(target_os = "macos", target_os = "linux", all(test, unix)))]
fn innermost_root<'a>(cwd: &Path, roots: &BTreeSet<&'a PathBuf>) -> Option<&'a PathBuf> {
    roots
        .iter()
        .copied()
        .filter(|root| is_within_root(cwd, root))
        .max_by_key(|root| root.components().count())
}

#[derive(Debug, Clone, Default)]
pub struct ProcessCollection {
    pub by_worktree: BTreeMap<PathBuf, Vec<ProcessInfo>>,
    pub complete: bool,
}

impl ProcessCollection {
    /// No process could be listed.
    fn incomplete() -> Self {
        Self {
            by_worktree: BTreeMap::new(),
            complete: false,
        }
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn decode_lsof_cwd(field: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    if !field.starts_with(b"/") {
        return None;
    }
    let mut path = Vec::with_capacity(field.len());
    let mut bytes = field.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        let decoded = match byte {
            // lsof prints some controls as ^X without escaping literal ^X.
            // Even an existing path with that spelling could be a different cwd.
            b'^' if matches!(bytes.peek(), Some(b'A'..=b'_')) => return None,
            b'\\' => match bytes.next()? {
                b'\\' => b'\\',
                b'b' => 8,
                b't' => b'\t',
                b'n' => b'\n',
                b'f' => 12,
                b'r' => b'\r',
                b'x' => {
                    let high = char::from(bytes.next()?).to_digit(16)?;
                    let low = char::from(bytes.next()?).to_digit(16)?;
                    match (high * 16 + low) as u8 {
                        0 | b'/' => return None,
                        value => value,
                    }
                }
                _ => return None,
            },
            b if b.is_ascii_control() => return None,
            b => b,
        };
        path.push(decoded);
    }
    Some(std::ffi::OsString::from_vec(path).into())
}

#[cfg(all(test, unix))]
#[test]
fn lsof_cwd_preserves_exact_bytes() {
    use std::os::unix::ffi::OsStrExt;

    for (field, expected) in [
        (&br"/caf\xc3\xa9"[..], &b"/caf\xc3\xa9"[..]),
        (b"/caf\xc3\xa9", b"/caf\xc3\xa9"),
        (br"/literal\\xc3\\n", br"/literal\xc3\n"),
        (br"/a\b\t\n\f\r\x7f\xFF", b"/a\x08\t\n\x0c\r\x7f\xff"),
        (br"/^lower", b"/^lower"),
    ] {
        assert_eq!(
            decode_lsof_cwd(field).unwrap().as_os_str().as_bytes(),
            expected
        );
    }
}

#[cfg(all(test, unix))]
#[test]
fn lsof_cwd_rejects_ambiguous_or_malformed_names() {
    for field in [
        "", "relative", "/^A", "/^\\n", "/^^", "/\\", "/\\q", "/\\x", "/\\x1", "/\\xgg", "/\\x00",
        "/\\x2f", "/\0",
    ] {
        assert_eq!(decode_lsof_cwd(field.as_bytes()), None, "{field:?}");
    }
}

#[cfg(target_os = "macos")]
pub fn collect_live_processes(worktree_roots: &[PathBuf], timeout: Duration) -> ProcessCollection {
    use std::process::Command;

    use crate::git::run_output_with_timeout;

    if worktree_roots.is_empty() {
        return ProcessCollection {
            by_worktree: BTreeMap::new(),
            complete: true,
        };
    }

    let mut cmd = Command::new("lsof");
    cmd.args(["-a", "-d", "cwd", "-F", "pcn"]);
    let Ok(output) = run_output_with_timeout(cmd, timeout) else {
        return ProcessCollection::incomplete();
    };

    if !output.status.success() && output.stdout.is_empty() {
        return ProcessCollection::incomplete();
    }

    let (ports_by_pid, ports_ok) = collect_listening_ports_macos(timeout);
    let mut processes = parse_lsof_cwds(&output.stdout, worktree_roots, &ports_by_pid);
    processes.complete &= output.status.success() && ports_ok;
    processes
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn parse_lsof_cwds(
    stdout: &[u8],
    worktree_roots: &[PathBuf],
    ports_by_pid: &BTreeMap<u32, Vec<u16>>,
) -> ProcessCollection {
    let unique_roots: BTreeSet<&PathBuf> = worktree_roots.iter().collect();

    let mut result: BTreeMap<PathBuf, Vec<ProcessInfo>> = BTreeMap::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd = String::new();
    let mut cwd_ok = stdout.ends_with(b"\n");

    for record in stdout.split_inclusive(|&byte| byte == b'\n') {
        let Some(line) = record.strip_suffix(b"\n") else {
            break;
        };
        if line.is_empty() {
            continue;
        }
        if let Some(pid_str) = line.strip_prefix(b"p") {
            match std::str::from_utf8(pid_str)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
            {
                Some(pid) => {
                    cwd_ok &= cur_pid.replace(pid).is_none();
                    cur_cmd.clear();
                }
                None => {
                    cwd_ok = false;
                    break;
                }
            }
        } else if let Some(cmd_str) = line.strip_prefix(b"c") {
            if cur_pid.is_some() {
                cur_cmd = String::from_utf8_lossy(cmd_str).into_owned();
            }
        } else if line.starts_with(b"f") {
            // File descriptor tag emitted by `lsof -F`.
        } else if let Some(path_str) = line.strip_prefix(b"n") {
            if let Some(pid) = cur_pid.take() {
                let Some(path) = decode_lsof_cwd(path_str) else {
                    cwd_ok = false;
                    continue;
                };
                let cwd = canonical_path(&path);
                if let Some(root) = innermost_root(&cwd, &unique_roots) {
                    let ports = ports_by_pid.get(&pid).cloned().unwrap_or_default();
                    result.entry(root.clone()).or_default().push(ProcessInfo {
                        pid,
                        command: cur_cmd.clone(),
                        ports,
                    });
                }
            } else {
                cwd_ok = false;
            }
        } else {
            cwd_ok = false;
            break;
        }
    }

    for procs in result.values_mut() {
        procs.sort_by_key(|p| p.pid);
    }

    ProcessCollection {
        by_worktree: result,
        complete: cwd_ok && cur_pid.is_none(),
    }
}

#[cfg(all(test, unix))]
#[test]
fn lsof_cwd_keeps_confirmed_matches_around_invalid_records() {
    let roots = ["ascii", "café", r"literal\name", "tab\t", "^A"]
        .map(|name| Path::new("/synthetic").join(name));
    let output = br"p10
csleep
fcwd
n/synthetic/ascii
p11
n/synthetic/caf\xc3\xa9/subdir
p12
n/synthetic/literal\\name
p13
n/synthetic/tab\t
";
    let parsed = parse_lsof_cwds(output, &roots, &BTreeMap::new());
    assert!(parsed.complete);
    assert!(!parse_lsof_cwds(b"p8\ncsleep\nfcwd\n", &roots, &BTreeMap::new()).complete);
    for (index, root) in roots[..4].iter().enumerate() {
        assert_eq!(parsed.by_worktree[root][0].pid, 10 + index as u32);
    }
    let mixed = [
        b"p8\nn/synthetic/^A\np9\nn/synthetic/\\xZZ\n".as_slice(),
        output,
    ]
    .concat();
    let parsed = parse_lsof_cwds(&mixed, &roots, &BTreeMap::new());
    assert!(!parsed.complete);
    assert_eq!(parsed.by_worktree.len(), 4);
    assert!(!parsed.by_worktree.contains_key(&roots[4]));
}

#[cfg(target_os = "macos")]
fn collect_listening_ports_macos(timeout: Duration) -> (BTreeMap<u32, Vec<u16>>, bool) {
    use std::process::Command;

    use crate::git::run_output_with_timeout;

    let mut cmd = Command::new("lsof");
    cmd.args(["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pn"]);
    let Ok(output) = run_output_with_timeout(cmd, timeout) else {
        return (BTreeMap::new(), false);
    };

    if !output.status.success() && output.stdout.is_empty() {
        // On macOS, `lsof` exits 1 with empty stdout and empty stderr when zero sockets match.
        if output.stderr.is_empty() {
            return (BTreeMap::new(), true);
        }
        return (BTreeMap::new(), false);
    }

    let mut map: BTreeMap<u32, BTreeSet<u16>> = BTreeMap::new();
    let mut cur_pid: Option<u32> = None;
    let mut complete = output.status.success();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(pid_str) = line.strip_prefix('p') {
            match pid_str.parse::<u32>() {
                Ok(pid) => cur_pid = Some(pid),
                Err(_) => {
                    complete = false;
                    break;
                }
            }
        } else if line.starts_with('f') || line.starts_with('T') {
            // File descriptor or TCP state tag emitted by `lsof -F`.
        } else if let Some(addr) = line.strip_prefix('n') {
            if let Some(pid) = cur_pid
                && let Some((_, port_str)) = addr.rsplit_once(':')
                && let Ok(port) = port_str.parse::<u16>()
            {
                map.entry(pid).or_default().insert(port);
            }
        } else {
            complete = false;
            break;
        }
    }

    (
        map.into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        complete,
    )
}

#[cfg(target_os = "linux")]
pub fn collect_live_processes_with_proc_root(
    proc_root: Option<&Path>,
    worktree_roots: &[PathBuf],
) -> ProcessCollection {
    inspect_proc(
        proc_root.unwrap_or_else(|| Path::new("/proc")),
        worktree_roots,
    )
}

/// Whether a `/proc` read failed because the process or descriptor is gone. Linux
/// reports ENOENT, or ESRCH when the process is reaped during a permission check.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn has_vanished(error: &std::io::Error) -> bool {
    // ESRCH has no stable `ErrorKind`.
    const ESRCH: i32 = 3;
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn inspect_proc(proc_root: &Path, worktree_roots: &[PathBuf]) -> ProcessCollection {
    use std::os::unix::fs::MetadataExt;
    if worktree_roots.is_empty() {
        return ProcessCollection {
            by_worktree: BTreeMap::new(),
            complete: true,
        };
    }
    let (Ok(entries), Ok(me)) = (
        std::fs::read_dir(proc_root),
        std::fs::metadata(proc_root.join("self")),
    ) else {
        return ProcessCollection::incomplete();
    };
    let unique_roots: BTreeSet<&PathBuf> = worktree_roots.iter().collect();
    let mut complete = true;
    let listening_inodes = collect_linux_listening_inodes(proc_root, &mut complete);
    let mut result: BTreeMap<PathBuf, Vec<ProcessInfo>> = BTreeMap::new();

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            complete = false;
            continue;
        };
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        match entry.metadata() {
            Ok(metadata) if metadata.uid() != me.uid() => continue,
            Ok(_) => (),
            Err(error) => {
                if !has_vanished(&error) {
                    complete = false;
                }
                continue;
            }
        }
        let cwd_raw = match std::fs::read_link(proc_dir.join("cwd")) {
            Ok(path) => path,
            Err(error) => {
                if !has_vanished(&error) {
                    complete = false;
                }
                continue;
            }
        };
        let cwd = canonical_path(&cwd_raw);
        let Some(root) = innermost_root(&cwd, &unique_roots) else {
            continue;
        };
        let comm = std::fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let Some(ports) = collect_linux_pid_ports(&proc_dir, &listening_inodes, &mut complete)
        else {
            continue;
        };
        result.entry(root.clone()).or_default().push(ProcessInfo {
            pid,
            command: comm,
            ports,
        });
    }

    for procs in result.values_mut() {
        procs.sort_by_key(|p| p.pid);
    }
    ProcessCollection {
        by_worktree: result,
        complete,
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn collect_linux_listening_inodes(root: &Path, complete: &mut bool) -> BTreeMap<String, u16> {
    let mut map = BTreeMap::new();
    for file in ["net/tcp", "net/tcp6"] {
        let Ok(content) = std::fs::read_to_string(root.join(file)) else {
            *complete = false;
            continue;
        };
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 || fields[3] != "0A" {
                continue;
            }
            if let Some((_, hex_port)) = fields[1].split_once(':')
                && let Ok(port) = u16::from_str_radix(hex_port, 16)
            {
                map.insert(fields[9].to_owned(), port);
            }
        }
    }
    map
}

/// Returns `None` if the process exited before its descriptors could be listed.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn collect_linux_pid_ports(
    proc_dir: &Path,
    inodes: &BTreeMap<String, u16>,
    complete: &mut bool,
) -> Option<Vec<u16>> {
    if inodes.is_empty() {
        return Some(Vec::new());
    }
    match std::fs::read_dir(proc_dir.join("fd")) {
        Ok(entries) => {
            let fds = entries.map(|entry| entry.map(|entry| entry.path()));
            collect_linux_fd_ports(fds, inodes, complete)
        }
        Err(error) if has_vanished(&error) => None,
        Err(_) => {
            *complete = false;
            Some(Vec::new())
        }
    }
}

/// Returns `None` if the listing shows that the process has exited. A single closed
/// descriptor is skipped.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn collect_linux_fd_ports(
    fds: impl IntoIterator<Item = std::io::Result<PathBuf>>,
    inodes: &BTreeMap<String, u16>,
    complete: &mut bool,
) -> Option<Vec<u16>> {
    let mut ports = BTreeSet::new();
    for fd in fds {
        let fd = match fd {
            Ok(fd) => fd,
            Err(error) if has_vanished(&error) => return None,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        let target = match std::fs::read_link(fd) {
            Ok(target) => target,
            Err(error) => {
                if !has_vanished(&error) {
                    *complete = false;
                }
                continue;
            }
        };
        let t_str = target.to_string_lossy();
        if let Some(inode) = t_str
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
            && let Some(&port) = inodes.get(inode)
        {
            ports.insert(port);
        }
    }
    Some(ports.into_iter().collect())
}

#[cfg(all(test, unix))]
#[test]
fn partial_proc_inspection_retains_visible_processes() {
    use std::fs;
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let tree = root.join("checkout");
    fs::create_dir(&tree).unwrap();
    let roots = [canonical_path(&tree)];
    assert!(!inspect_proc(root, &roots).complete);
    for dir in ["self", "net", "123"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    symlink(&tree, root.join("123/cwd")).unwrap();
    fs::write(root.join("123/comm"), "server").unwrap();
    // Listing a regular file fails with a real error, not a vanished one.
    fs::write(root.join("123/fd"), "").unwrap();
    fs::write(
        root.join("net/tcp"),
        "header\n0: 00000000:1F90 0 0A 0 0 0 0 0 42\n",
    )
    .unwrap();
    let partial = inspect_proc(root, &roots);
    assert!(!partial.complete);
    assert_eq!(partial.by_worktree[&roots[0]][0].pid, 123);
    fs::write(root.join("net/tcp6"), "header\n").unwrap();
    assert!(!inspect_proc(root, &roots).complete);
    fs::remove_file(root.join("123/fd")).unwrap();
    fs::create_dir(root.join("123/fd")).unwrap();
    symlink("socket:[42]", root.join("123/fd/3")).unwrap();
    let full = inspect_proc(root, &roots);
    assert!(full.complete);
    assert_eq!(full.by_worktree[&roots[0]][0].ports, vec![8080]);
}

#[cfg(all(test, unix))]
#[test]
fn vanished_descriptor_is_skipped() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let fd = |name: &str| tmp.path().join(name);
    symlink("socket:[42]", fd("3")).unwrap();
    symlink("socket:[43]", fd("5")).unwrap();
    let inodes = BTreeMap::from([("42".to_owned(), 8080), ("43".to_owned(), 9090)]);
    let mut complete = true;
    // Descriptor 4 was listed, then closed before its link was read.
    let fds = [Ok(fd("3")), Ok(fd("4")), Ok(fd("5"))];
    let ports = collect_linux_fd_ports(fds, &inodes, &mut complete);
    assert_eq!(ports, Some(vec![8080, 9090]));
    assert!(complete);
}

#[cfg(all(test, unix))]
#[test]
fn exited_process_is_not_listed() {
    use std::fs;
    use std::io::Error;
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let tree = root.join("checkout");
    for dir in ["checkout", "self", "net", "123"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    symlink(&tree, root.join("123/cwd")).unwrap();
    fs::write(
        root.join("net/tcp"),
        "header\n0: 00000000:1F90 0 0A 0 0 0 0 0 42\n",
    )
    .unwrap();
    fs::write(root.join("net/tcp6"), "header\n").unwrap();
    // The fd folder is gone by the time it is read.
    let report = inspect_proc(root, &[canonical_path(&tree)]);
    assert!(report.complete);
    assert!(report.by_worktree.is_empty());

    // The process exits part way through the listing: ENOENT or ESRCH.
    let inodes = BTreeMap::from([("42".to_owned(), 8080)]);
    for code in [2, 3] {
        let mut complete = true;
        let fds = [Err(Error::from_raw_os_error(code))];
        assert_eq!(collect_linux_fd_ports(fds, &inodes, &mut complete), None);
        assert!(complete);
    }
}

#[cfg(all(test, unix))]
#[test]
fn unreadable_descriptors_leave_the_check_incomplete() {
    use std::fs;
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let tree = root.join("checkout");
    for dir in ["checkout", "self", "net", "123", "123/fd"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    symlink(&tree, root.join("123/cwd")).unwrap();
    fs::write(
        root.join("net/tcp"),
        "header\n0: 00000000:1F90 0 0A 0 0 0 0 0 42\n",
    )
    .unwrap();
    fs::write(root.join("net/tcp6"), "header\n").unwrap();
    let roots = [canonical_path(&tree)];
    let fd_dir = root.join("123/fd");
    fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = inspect_proc(root, &roots);
    fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!denied.complete);
    assert_eq!(denied.by_worktree[&roots[0]][0].pid, 123);

    symlink("socket:[42]", fd_dir.join("3")).unwrap();
    // A regular file is not a link, so reading it fails with EINVAL.
    fs::write(fd_dir.join("4"), "").unwrap();
    let inodes = BTreeMap::from([("42".to_owned(), 8080)]);
    for fds in [
        [Ok(fd_dir.join("4")), Ok(fd_dir.join("3"))],
        [
            Err(Error::from(ErrorKind::PermissionDenied)),
            Ok(fd_dir.join("3")),
        ],
    ] {
        let mut complete = true;
        let ports = collect_linux_fd_ports(fds, &inodes, &mut complete);
        assert_eq!(ports, Some(vec![8080]));
        assert!(!complete);
    }
}

#[cfg(all(test, unix))]
#[test]
fn canonical_or_ancestor_path_resolves_symlink_ancestor_after_removal() {
    use std::fs;
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let real_parent = tmp.path().join("real_ws");
    fs::create_dir(&real_parent).unwrap();
    let alias_parent = tmp.path().join("alias_ws");
    symlink(&real_parent, &alias_parent).unwrap();

    let wt_via_alias = alias_parent.join("sub").join("wt");
    fs::create_dir_all(&wt_via_alias).unwrap();
    let before = canonical_or_ancestor_path(&wt_via_alias);
    assert_eq!(before, canonical_path(&wt_via_alias));

    fs::remove_dir_all(real_parent.join("sub")).unwrap();
    let after = canonical_or_ancestor_path(&wt_via_alias);
    assert_eq!(after, before);
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn collect_live_processes(
    _worktree_roots: &[PathBuf],
    _timeout: Duration,
) -> ProcessCollection {
    ProcessCollection::incomplete()
}
