//! Persistent tenant -> uid registry for per-tenant process isolation.
//!
//! A tenant's uid used to be `base + fnv(tenant) % span`, a pure
//! function of the tenant id. Any such function maps more tenant ids
//! than there are uids, so two distinct tenants could derive the same
//! uid. The consumers refused every tenant of a colliding group, which
//! still left two gaps: a newly added tenant could take an existing
//! tenant offline just by choosing a colliding id, and a tenant whose
//! uid was free only because the previous holder had left the desired
//! set inherited ownership of whatever that holder left on disk
//! (durable object storage survives absence from the desired set).
//!
//! The registry closes both. It records every tenant -> uid assignment
//! ever made in one file, allocated under an exclusive lock and never
//! reassigned:
//!
//! - A tenant seen for the first time gets its old hash uid
//!   ([`crate::tenant_uid`]) when no registered tenant holds it, so
//!   existing deployments keep every non-colliding tenant's uid on
//!   upgrade (no ownership churn).
//! - Otherwise it probes forward (wrapping inside the range) to the
//!   next uid no registered tenant holds.
//! - Entries are sticky: a tenant that leaves the desired set keeps its
//!   uid reserved, so a later tenant never inherits files the earlier
//!   one left behind. A full range refuses new tenants (fail closed);
//!   it never recycles a uid.
//!
//! One process writes the registry (of-host, the component that
//! setuids tenant processes); every other consumer (the provider's
//! socket peer gate, the container agent's socket owner) only reads it
//! and withholds a tenant until the writer has registered it. Writes
//! are write-temp-fsync-rename, so a reader never observes a partial
//! file.
//!
//! File format (text, one entry per line, sorted by tenant):
//!
//! ```text
//! # of tenant uid registry v1
//! <uid> <segment_encode(tenant)>
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const HEADER: &str = "# of tenant uid registry v1";

/// Result of one [`UidRegistry::allocate`] call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UidAllocation {
    /// The uid of every requested tenant that holds one.
    pub uids: BTreeMap<String, u32>,
    /// Requested tenants that could not get a uid because every uid in
    /// the range is already held by another tenant.
    pub exhausted: BTreeSet<String>,
}

/// Handle on one registry file covering the uid range
/// `[base, base + span)`.
#[derive(Clone, Debug)]
pub struct UidRegistry {
    path: PathBuf,
    base: u32,
    span: u32,
}

impl UidRegistry {
    /// New handle. Fails on an empty or overflowing range; touches no
    /// file.
    pub fn new(path: impl Into<PathBuf>, base: u32, span: u32) -> io::Result<Self> {
        if span == 0 || base.checked_add(span).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "uid registry range must be non-empty and must not overflow",
            ));
        }
        Ok(Self {
            path: path.into(),
            base,
            span,
        })
    }

    /// Registry file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writer side: make sure every tenant in `tenants` holds a uid,
    /// registering the new ones, and return the uid of each requested
    /// tenant. Runs under an exclusive lock on a sibling lock file, so
    /// concurrent writers serialize; the registry file is replaced
    /// atomically (mode `0644`, readable by the other consumers).
    ///
    /// Creates the parent directory (`0755`) when missing. Fails closed
    /// (`Err`) when the directory or the file is not owned by this
    /// process's euid, is group/world-writable, when an ancestor can be
    /// replaced or redirected by another principal, or the file does not
    /// parse — callers must then refuse every tenant, never fall back
    /// to the hash.
    pub fn allocate(&self, tenants: &[String]) -> io::Result<UidAllocation> {
        let dir = self.parent_dir()?;
        ensure_registry_dir(dir)?;
        let _lock = self.lock(dir)?;
        let mut entries = self.read_entries(true)?.unwrap_or_default();
        let assigned = self.assign_new(&mut entries, tenants);
        if assigned.changed {
            crate::atomic_write(&self.path, render(&entries).as_bytes(), 0o644)?;
        }
        let mut out = UidAllocation {
            exhausted: assigned.refused,
            ..UidAllocation::default()
        };
        for tenant in tenants {
            if let Some(uid) = entries.get(tenant) {
                out.uids.insert(tenant.clone(), *uid);
            }
        }
        Ok(out)
    }

    /// Reader side: every registered tenant -> uid. A missing file is
    /// an empty registry (the writer has not registered anyone yet).
    ///
    /// Fails closed (`Err`) when the file or its directory is
    /// group/world-writable, when an ancestor can be replaced or
    /// redirected by another principal, when the file and its directory
    /// have different owners, when the owner is a uid inside the tenant
    /// range, or when the file does not parse.
    pub fn load(&self) -> io::Result<BTreeMap<String, u32>> {
        Ok(self.read_entries(false)?.unwrap_or_default())
    }

    fn parent_dir(&self) -> io::Result<&Path> {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "uid registry path has no parent directory",
                )
            })
    }

    fn lock(&self, dir: &Path) -> io::Result<std::fs::File> {
        let name = self.path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "uid registry path has no file name",
            )
        })?;
        let lock_path = dir.join(format!(".{}.lock", name.to_string_lossy()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        loop {
            // SAFETY: flock(2) on a valid, owned descriptor; the result is checked.
            if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) } == 0 {
                return Ok(file);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// `Ok(None)` when the file does not exist.
    fn read_entries(&self, writer: bool) -> io::Result<Option<BTreeMap<String, u32>>> {
        let meta = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !meta.file_type().is_file() {
            return Err(invalid("uid registry is not a regular file"));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(denied("uid registry is group/world-writable"));
        }
        if writer {
            // SAFETY: geteuid(2) has no preconditions and cannot fail.
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(denied("uid registry is owned by another uid"));
            }
        } else {
            let dir_fd = crate::open_dir_chain(self.parent_dir()?, None)?;
            let dir_meta = dir_fd.meta()?;
            if dir_meta.mode & 0o022 != 0 {
                return Err(denied("uid registry directory is group/world-writable"));
            }
            if dir_meta.uid != meta.uid() {
                return Err(denied(
                    "uid registry and its directory have different owners",
                ));
            }
            if self.in_range(meta.uid()) {
                return Err(denied("uid registry is owned by a tenant uid"));
            }
        }
        let text = std::fs::read_to_string(&self.path)?;
        self.parse(&text).map(Some)
    }

    fn in_range(&self, uid: u32) -> bool {
        uid >= self.base && uid - self.base < self.span
    }

    fn parse(&self, text: &str) -> io::Result<BTreeMap<String, u32>> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(invalid("uid registry header missing or unknown version"));
        }
        let mut entries = BTreeMap::new();
        let mut held = BTreeSet::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (uid, tenant) = line
                .split_once(' ')
                .ok_or_else(|| invalid("uid registry line is malformed"))?;
            let uid: u32 = uid
                .parse()
                .map_err(|_| invalid("uid registry uid is not a number"))?;
            let tenant = crate::segment_decode(tenant)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| invalid("uid registry tenant is malformed"))?;
            if !self.in_range(uid) {
                return Err(invalid(
                    "uid registry entry is outside the configured range",
                ));
            }
            if !held.insert(uid) {
                return Err(invalid("uid registry assigns one uid to two tenants"));
            }
            if entries.insert(tenant, uid).is_some() {
                return Err(invalid("uid registry lists a tenant twice"));
            }
        }
        Ok(entries)
    }

    /// Register every unregistered tenant of `tenants` in `entries`.
    ///
    /// Two passes keep upgrades churn-free: first every new tenant whose
    /// hash uid is free and wanted by no other new tenant takes it (so
    /// a probing tenant can never displace a tenant that would have
    /// kept its old uid), then the rest probe forward in sorted order.
    fn assign_new(&self, entries: &mut BTreeMap<String, u32>, tenants: &[String]) -> Assigned {
        let mut held: BTreeSet<u32> = entries.values().copied().collect();
        let new: BTreeSet<&String> = tenants
            .iter()
            .filter(|t| !t.is_empty() && !entries.contains_key(*t))
            .collect();
        let mut wanted: BTreeMap<u32, usize> = BTreeMap::new();
        for tenant in &new {
            *wanted
                .entry(crate::tenant_uid(self.base, self.span, tenant))
                .or_default() += 1;
        }
        let mut out = Assigned::default();
        let mut pending = Vec::new();
        for tenant in new {
            let preferred = crate::tenant_uid(self.base, self.span, tenant);
            if !held.contains(&preferred) && wanted.get(&preferred) == Some(&1) {
                held.insert(preferred);
                entries.insert(tenant.clone(), preferred);
                out.changed = true;
            } else {
                pending.push((tenant, preferred));
            }
        }
        for (tenant, preferred) in pending {
            let offset = preferred - self.base;
            let free = (0..self.span)
                .map(|step| self.base + ((offset as u64 + step as u64) % self.span as u64) as u32)
                .find(|uid| !held.contains(uid));
            match free {
                Some(uid) => {
                    held.insert(uid);
                    entries.insert(tenant.clone(), uid);
                    out.changed = true;
                }
                None => {
                    out.refused.insert(tenant.clone());
                }
            }
        }
        out
    }
}

#[derive(Default)]
struct Assigned {
    changed: bool,
    refused: BTreeSet<String>,
}

fn render(entries: &BTreeMap<String, u32>) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    for (tenant, uid) in entries {
        out.push_str(&format!("{uid} {}\n", crate::segment_encode(tenant)));
    }
    out
}

/// Create the registry directory (`0755`, traversable and readable by
/// the reader processes) when missing, then require it to be a real
/// directory owned by our euid that nobody else can write. The walk and
/// creation use the shared descriptor-based helper, so planted symlinks and
/// replaceable ancestors are refused here as well.
fn ensure_registry_dir(dir: &Path) -> io::Result<()> {
    let fd = crate::open_dir_chain(dir, Some(0o755))?;
    let meta = fd.meta()?;
    if meta.uid != crate::euid() {
        return Err(denied("uid registry directory is owned by another uid"));
    }
    if meta.mode & 0o022 != 0 {
        return Err(denied("uid registry directory is group/world-writable"));
    }
    Ok(())
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn denied(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u32 = 60_000;
    const SPAN: u32 = 2_000;

    fn ids(tenants: &[&str]) -> Vec<String> {
        tenants.iter().map(|t| t.to_string()).collect()
    }

    fn scratch(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "of-uidreg-{name}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// Two tenant ids that the old hash maps to the same uid.
    fn colliding_pair(base: u32, span: u32) -> (String, String) {
        let mut seen = std::collections::HashMap::new();
        for i in 0..(span as u64 * 4) {
            let t = format!("tenant-{i}");
            if let Some(other) = seen.insert(crate::tenant_uid(base, span, &t), t.clone()) {
                return (other, t);
            }
        }
        panic!("no collision found in span {span}");
    }

    #[test]
    fn colliding_ids_get_distinct_uids() {
        let dir = scratch("collide");
        let reg = UidRegistry::new(dir.join("uids"), BASE, SPAN).unwrap();
        let (a, b) = colliding_pair(BASE, SPAN);
        assert_eq!(
            crate::tenant_uid(BASE, SPAN, &a),
            crate::tenant_uid(BASE, SPAN, &b)
        );
        // `a` exists first and keeps its old uid; `b` arrives later.
        let first = reg.allocate(&ids(&[&a])).unwrap();
        assert_eq!(first.uids[&a], crate::tenant_uid(BASE, SPAN, &a));
        let second = reg.allocate(&ids(&[&a, &b])).unwrap();
        assert!(second.exhausted.is_empty());
        assert_eq!(second.uids[&a], first.uids[&a], "incumbent keeps its uid");
        assert_ne!(second.uids[&a], second.uids[&b]);
        assert!(reg.in_range(second.uids[&b]));
        // Arriving in the same call: still distinct, both served.
        let dir2 = scratch("collide-same-call");
        let reg2 = UidRegistry::new(dir2.join("uids"), BASE, SPAN).unwrap();
        let both = reg2.allocate(&ids(&[&b, &a])).unwrap();
        assert_eq!(both.uids.len(), 2);
        assert_ne!(both.uids[&a], both.uids[&b]);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn non_colliding_ids_keep_their_old_uid() {
        let dir = scratch("legacy");
        let reg = UidRegistry::new(dir.join("uids"), BASE, SPAN).unwrap();
        let (a, b) = colliding_pair(BASE, SPAN);
        let solo = ids(&["alpha", "beta", "gamma"]);
        let mut wanted = solo.clone();
        wanted.push(a.clone());
        wanted.push(b.clone());
        // First run after an upgrade: every tenant is new to the file.
        let got = reg.allocate(&wanted).unwrap();
        for tenant in &solo {
            assert_eq!(got.uids[tenant], crate::tenant_uid(BASE, SPAN, tenant));
        }
        assert_ne!(got.uids[&a], got.uids[&b]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn probing_never_displaces_a_tenant_that_keeps_its_old_uid() {
        // `a`/`b` collide on uid U; `c` hashes to the uid the probe from U
        // reaches first. `c` must still get its own hash uid.
        let dir = scratch("probe");
        let reg = UidRegistry::new(dir.join("uids"), BASE, SPAN).unwrap();
        let (a, b) = colliding_pair(BASE, SPAN);
        let u = crate::tenant_uid(BASE, SPAN, &a);
        let next = BASE + (u - BASE + 1) % SPAN;
        let c = (0..SPAN as u64 * 8)
            .map(|i| format!("neighbour-{i}"))
            .find(|t| crate::tenant_uid(BASE, SPAN, t) == next)
            .expect("a tenant hashing to the next uid");
        let got = reg.allocate(&ids(&[&a, &b, &c])).unwrap();
        assert_eq!(got.uids[&c], next);
        let all: BTreeSet<u32> = got.uids.values().copied().collect();
        assert_eq!(all.len(), 3);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn uids_are_stable_across_reload() {
        let dir = scratch("reload");
        let path = dir.join("uids");
        let (a, b) = colliding_pair(BASE, SPAN);
        let wanted = ids(&[&a, &b, "alpha"]);
        let before = UidRegistry::new(&path, BASE, SPAN)
            .unwrap()
            .allocate(&wanted)
            .unwrap();
        // A fresh handle (a restarted process) reads the same answers,
        // whatever order the tenants arrive in.
        let reg = UidRegistry::new(&path, BASE, SPAN).unwrap();
        let mut rev = wanted.clone();
        rev.reverse();
        assert_eq!(reg.allocate(&rev).unwrap(), before);
        assert_eq!(reg.load().unwrap(), before.uids);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn departed_tenant_keeps_its_uid_reserved() {
        let dir = scratch("sticky");
        let reg = UidRegistry::new(dir.join("uids"), BASE, SPAN).unwrap();
        let (a, b) = colliding_pair(BASE, SPAN);
        let ua = reg.allocate(&ids(&[&a])).unwrap().uids[&a];
        // `a` leaves the desired set; `b` must not inherit its uid.
        let got = reg.allocate(&ids(&[&b])).unwrap();
        assert_ne!(got.uids[&b], ua);
        // `a` returns and gets the same uid back.
        assert_eq!(reg.allocate(&ids(&[&a, &b])).unwrap().uids[&a], ua);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn full_range_refuses_new_tenants() {
        let dir = scratch("full");
        let reg = UidRegistry::new(dir.join("uids"), BASE, 2).unwrap();
        let got = reg.allocate(&ids(&["ta", "tb", "tc"])).unwrap();
        assert_eq!(got.uids.len(), 2);
        assert_eq!(got.exhausted.len(), 1);
        let held: BTreeSet<u32> = got.uids.values().copied().collect();
        assert_eq!(held, [BASE, BASE + 1].into_iter().collect());
        // Registered tenants keep their uids; the refused one stays out.
        let again = reg.allocate(&ids(&["ta", "tb", "tc"])).unwrap();
        assert_eq!(again, got);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reader_sees_writer_entries_and_missing_file_is_empty() {
        let dir = scratch("reader");
        let path = dir.join("sub").join("uids");
        let reader = UidRegistry::new(&path, BASE, SPAN).unwrap();
        assert!(reader.load().unwrap().is_empty());
        let writer = UidRegistry::new(&path, BASE, SPAN).unwrap();
        let got = writer.allocate(&ids(&["alpha", "beta"])).unwrap();
        assert_eq!(reader.load().unwrap(), got.uids);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The registry is only as safe as the directories above it. A valid
    /// leaf below a group/world-writable non-sticky ancestor can be renamed
    /// aside and replaced, so both the writer and the reader must fail
    /// closed even when the registry directory itself still looks correct.
    #[test]
    fn writable_ancestor_fails_writer_and_reader_closed() {
        let dir = scratch("writable-ancestor");
        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = shared.join("registry").join("uids");
        let reg = UidRegistry::new(&path, BASE, SPAN).unwrap();
        reg.allocate(&ids(&["alpha"])).unwrap();
        assert_eq!(reg.load().unwrap().len(), 1);

        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o2777)).unwrap();
        let err = reg.allocate(&ids(&["beta"])).unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");
        let err = reg.load().unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A symlinked ancestor must not be resolved on either side of the
    /// registry, even when the directory behind it passes every mode check.
    #[test]
    fn symlinked_ancestor_fails_writer_and_reader_closed() {
        let dir = scratch("symlink-ancestor");
        let outside = dir.join("outside");
        let registry = outside.join("registry");
        std::fs::create_dir_all(&registry).unwrap();
        for path in [&outside, &registry] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let link = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        // SAFETY: `path` is a valid NUL-terminated path; lchown(2) only
        // reads it and the result is checked.
        let c_link = std::ffi::CString::new(link.as_os_str().as_encoded_bytes()).unwrap();
        if unsafe { libc::lchown(c_link.as_ptr(), 65_534, 65_534) } != 0 && crate::euid() == 0 {
            eprintln!("SKIP: cannot re-own the planted symlink on this host");
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
        let path = link.join("registry").join("uids");
        let reg = UidRegistry::new(&path, BASE, SPAN).unwrap();
        let err = reg.allocate(&ids(&["alpha"])).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        // Seed a valid registry behind the link without going through the
        // link, then verify the reader refuses the symlinked path as well.
        let direct = UidRegistry::new(registry.join("uids"), BASE, SPAN).unwrap();
        direct.allocate(&ids(&["alpha"])).unwrap();
        let err = reg.load().unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn malformed_or_inconsistent_file_fails_closed() {
        let dir = scratch("corrupt");
        let path = dir.join("uids");
        let reg = UidRegistry::new(&path, BASE, SPAN).unwrap();
        for body in [
            "garbage\n".to_string(),
            format!("{HEADER}\n{BASE} ta\n{BASE} tb\n"),
            format!("{HEADER}\n{BASE} ta\n{} ta\n", BASE + 1),
            format!("{HEADER}\n{} ta\n", BASE + SPAN),
            format!("{HEADER}\n{BASE}\n"),
        ] {
            std::fs::write(&path, body.as_bytes()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(reg.load().is_err(), "{body:?}");
            assert!(reg.allocate(&ids(&["tc"])).is_err(), "{body:?}");
        }
        // A file anyone may rewrite is never trusted.
        std::fs::write(&path, format!("{HEADER}\n").as_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(reg.load().is_err());
        assert!(reg.allocate(&ids(&["tc"])).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tenant_ids_round_trip_through_the_file() {
        let dir = scratch("encode");
        let path = dir.join("uids");
        let wanted = ids(&["team:a", "a.b_c-d", "x y"]);
        let got = UidRegistry::new(&path, BASE, SPAN)
            .unwrap()
            .allocate(&wanted)
            .unwrap();
        assert_eq!(got.uids.len(), 3);
        assert_eq!(
            UidRegistry::new(&path, BASE, SPAN).unwrap().load().unwrap(),
            got.uids
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_empty_or_overflowing_range() {
        assert!(UidRegistry::new("/x/uids", BASE, 0).is_err());
        assert!(UidRegistry::new("/x/uids", u32::MAX, 2).is_err());
    }
}
