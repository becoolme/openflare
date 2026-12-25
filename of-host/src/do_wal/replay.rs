//! Restore/export replay of uploaded Durable Object WAL segment chains.
//!
//! The chain scan, anchor floor and commit-boundary rules live here so the
//! full-class restore path and single-object export path cannot drift apart.
//! Restore remains fail-closed for interior corruption; export may use the
//! committed prefix and report the chain stop as `incomplete`.

use super::{anchor_key, database_id, parse_wal_key, wal_prefix};
use crate::do_placement_store::SnapRef;
use of_objstore::ObjectStore;
use of_sql::seg::{self, SegFrame, Segment};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

// ---------- errors ----------

#[derive(Debug, thiserror::Error)]
pub enum WalErr {
    #[error("store: {0}")]
    Store(#[from] of_objstore::StoreError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("seg: {0}")]
    Seg(#[from] seg::SegError),
    #[error("integrity: {0}")]
    Integrity(String),
    #[error("replay deadline exceeded")]
    Deadline,
}

fn check_replay_deadline(deadline: Option<Instant>) -> Result<(), WalErr> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(WalErr::Deadline);
    }
    Ok(())
}

// ---------- reports ----------

/// Outcome of one replay pass (restore path).
#[derive(Debug, Default)]
pub struct ReplayReport {
    /// `{epoch}/0/` stems skipped by policy (P0-C -- never adoptable).
    pub genesis_segments_skipped: u64,
    pub stems_seen: usize,
    pub stems_applied: usize,
    pub segs_applied: usize,
    pub frames_applied: usize,
    /// Logical frame index of the last applied commit.
    pub last_commit_frame: u64,
    /// Listed segments dropped past the chain break (loss visible).
    pub segs_skipped: usize,
    /// Chain ended early (gap / corrupt / missing head).
    pub truncated: bool,
    /// Adoption vetoed by invariant I1 -- the baseline was committed
    /// by a different epoch or is a `Final` image; segments were
    /// never consulted.
    pub epoch_mismatch: bool,
    /// Stems whose chain was SELECTED (anchor proved coverage,
    /// frames above the image boundary existed) but whose
    /// fold/apply/integrity step then FAILED -- i.e. data that should
    /// have been adopted was not. Callers must treat `>0` as a
    /// restore failure (retryable), never as a clean restore: the
    /// image alone is self-consistent but silently NEWER-state-
    /// dropping. Distinct from `segs_skipped`, which counts
    /// policy-legitimate skips -- foreign epochs/seqs, empty chains,
    /// frames below the image floor, torn tails, and the I3
    /// coverage-proven "serve the image" shapes.
    pub stems_rejected: usize,
    /// MIG-17c-r2: listed segs that broke the chain while LATER
    /// segments at the same `{epoch}/{seq}` label provably exist in
    /// the listing -- an interior hole or a corrupt interior object
    /// (bad sha/magic, wrong epoch/id/lsn, broken wal_begin link),
    /// NOT a torn tail. Interior corruption is repairable state loss
    /// -> every stem it hits counts into `stems_rejected` (fail
    /// closed) and `of_host_do_wal_replay_segs_corrupt_total`. A
    /// break with NO later segments stays `truncated` -- the classic
    /// writer-died-mid-upload tail, a legitimate skip.
    pub segs_corrupt: usize,
    /// MIG-17c-r3: listed segs that could not be adopted because the
    /// cumulative frame bytes crossed `replay_max_bytes`. NOT
    /// corruption -- a configured bound, unfixable by retry alone
    /// (needs a larger `doWalReplayMaxBytes` or chain abandonment
    /// per the section 13 runbook). Every stem it hits still counts into
    /// `stems_rejected`: the capped-out segments ARE committed
    /// writes, and serving image+prefix would silently drop them --
    /// even when the cap lands exactly on the chain's tail (that
    /// last seg is committed data, not a torn tail).
    pub cap_exceeded: usize,
}

/// Why a single-object export could not consume the whole uploaded chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StemStop {
    /// The chain tail ended early (a missing or damaged trailing object).
    ChainTruncated,
    /// A gap or corrupt segment had later chain objects behind it.
    ChainCorrupt,
    /// The configured replay byte cap stopped decoding.
    ReplayCap,
    /// The chain exists but its coverage anchor is missing or malformed.
    AnchorMissing,
    /// The first chain frame is above the snapshot image boundary.
    ChainStartsAboveImage,
    /// The chain does not reach the image end recorded in the anchor.
    ChainShortOfImageEnd,
}

impl std::fmt::Display for StemStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ChainTruncated => "wal chain truncated",
            Self::ChainCorrupt => "wal chain has a gap or corrupt segment",
            Self::ReplayCap => "wal replay byte cap reached",
            Self::AnchorMissing => "wal chain anchor missing or malformed",
            Self::ChainStartsAboveImage => "wal chain starts above the snapshot image boundary",
            Self::ChainShortOfImageEnd => "wal chain stops before the snapshot image end",
        })
    }
}

/// Outcome of replaying one stem onto an already staged image.
#[derive(Debug, Default)]
pub struct StemReplay {
    /// Segments listed at the baseline label, whether adopted or not.
    pub listed: usize,
    /// Frames written into the staged image.
    pub frames_applied: usize,
    /// LSN of the segment containing the last applied commit frame.
    pub replayed_through_lsn: Option<u64>,
    /// Logical frame index of the last applied commit.
    pub last_commit_frame: Option<u64>,
    /// True when the chain stopped before all uploaded committed data.
    pub incomplete: bool,
    /// Typed stop reason when `incomplete` is true.
    pub stop: Option<StemStop>,
    /// Whether any frames were written. False means the staged image is
    /// exactly the baseline (which can still be a complete, valid export).
    pub applied: bool,
    /// The anchor's image boundary and image end when a v2 anchor was
    /// read. Export uses the boundary to decide whether an object absent
    /// from the snapshot can be reconstructed from the chain alone.
    pub image_frame: Option<u64>,
    pub image_end: Option<u64>,
}

// ---------- staging guard ----------

/// Removes the wal-replay staging dir on drop (#418). The staging
/// block has early `?` returns (stage creation, baseline copy,
/// swap rename) and a `continue` (unfoldable image journal) that
/// bypass end-of-iteration cleanup; the guard makes removal happen
/// on every exit path. A host crash cannot run `Drop` -- that
/// leftover is the sweep's job, through the stage suffix in
/// `crate::do_placement::LEASE_FILE_SUFFIXES`.
struct ReplayStageGuard(PathBuf);

impl Drop for ReplayStageGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------- chain scan ----------

#[derive(Debug)]
struct ChainFrame {
    /// Logical frame index in the WAL generation.
    index: u64,
    /// Segment LSN this frame was decoded from.
    lsn: u64,
    frame: SegFrame,
}

#[derive(Debug, Default)]
struct StemChain {
    frames: Vec<ChainFrame>,
    page_size: u32,
    listed: usize,
    segs_read: usize,
    corrupt: usize,
    capped: usize,
    truncated: bool,
    cap_at: Option<(u64, u64)>,
}

struct ChainScanCtx<'a> {
    store: &'a Arc<dyn ObjectStore>,
    class_key: &'a str,
    stem: &'a str,
    writer_epoch: u64,
    snap_seq: u64,
    replay_max_bytes: u64,
    tenant: &'a str,
}

/// List, decode and chain-verify every contiguous segment of one stem at
/// `{writer_epoch}/{snap_seq}`. `total_bytes` is cumulative across stems in
/// the restore path and is advanced exactly like the pre-refactor scanner:
/// bytes of successfully decoded segments count even when a later segment
/// rejects that stem.
fn scan_stem_chain(
    ctx: &ChainScanCtx<'_>,
    total_bytes: &mut u64,
    deadline: Option<Instant>,
) -> Result<StemChain, WalErr> {
    let store = ctx.store;
    let class_key = ctx.class_key;
    let stem = ctx.stem;
    let writer_epoch = ctx.writer_epoch;
    let snap_seq = ctx.snap_seq;
    let replay_max_bytes = ctx.replay_max_bytes;
    let tenant = ctx.tenant;
    check_replay_deadline(deadline)?;
    // RV-R28 #3: the chain listing is scoped to THIS stem's own
    // `{stem}/{epoch}/{seq}/` prefix -- bounded by that chain's
    // segment count, never the whole class's key space.
    let pfx = format!(
        "{}{stem}/{writer_epoch:016x}/{snap_seq:016x}/",
        wal_prefix(class_key)
    );
    let page = match of_objstore::block_on_store(store.list(&pfx)) {
        Ok(v) => v,
        Err(e) => return Err(WalErr::Store(e)),
    };
    if page.truncated {
        // chain prefix incomplete -> cannot prove chain continuity -> fail closed.
        return Err(WalErr::Store(of_objstore::StoreError::unavailable(
            true,
            "wal chain listing truncated",
        )));
    }
    let mut entries = page.entries;
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let mut out = StemChain::default();
    let mut expect_lsn = 1u64;
    let mut expect_wal_begin: Option<u64> = None;
    // MIG-17c-r2: is the break INTERIOR corruption or a torn
    // tail? `later(idx)` = the listing still contains chain segs
    // for this `{epoch}/{seq}` label after `idx` -- the gap is
    // interior (repairable corruption -> reject), not a tail.
    let later = |at: usize| -> bool {
        entries[at + 1..].iter().any(|x| {
            matches!(
                parse_wal_key(&x.key),
                Some((_, ep, sq, l))
                    if ep == writer_epoch && sq == snap_seq && l != u64::MAX
            )
        })
    };
    for (ei, e) in entries.iter().enumerate() {
        let Some((_, ep, sq, lsn)) = parse_wal_key(&e.key) else {
            continue;
        };
        if ep != writer_epoch || sq != snap_seq || lsn == u64::MAX {
            continue;
        }
        out.listed += 1;
        if lsn != expect_lsn {
            // Missing head/interior seg -- the entry itself IS a
            // later chain seg, so the hole is always interior.
            out.corrupt += 1;
            break;
        }
        check_replay_deadline(deadline)?;
        let Some(obj) = of_objstore::block_on_store(store.get(&e.key)).map_err(WalErr::Store)?
        else {
            if later(ei) {
                out.corrupt += 1;
            } else {
                out.truncated = true;
            }
            break;
        };
        let s = match seg::decode(&obj.body) {
            Ok(s) => s,
            Err(se) => {
                if later(ei) {
                    out.corrupt += 1;
                    tracing::error!(
                        tenant = %tenant, class = %class_key, stem = %stem,
                        lsn, err = %se, key = %e.key,
                        "do wal replay: interior segment undecodable -- stem rejected"
                    );
                } else {
                    out.truncated = true;
                }
                break;
            }
        };
        if s.epoch != writer_epoch || s.database_id != database_id(class_key, stem) || s.lsn != lsn
        {
            if later(ei) {
                out.corrupt += 1;
                tracing::error!(
                    tenant = %tenant, class = %class_key, stem = %stem,
                    lsn, seg_epoch = s.epoch, seg_db = %s.database_id,
                    "do wal replay: interior segment failed identity re-verify -- stem rejected"
                );
            } else {
                out.truncated = true;
            }
            break;
        }
        if out.page_size != 0 && s.page_size != out.page_size {
            if later(ei) {
                out.corrupt += 1;
                tracing::error!(
                    tenant = %tenant, class = %class_key, stem = %stem,
                    lsn, seg_page_size = s.page_size, chain_page_size = out.page_size,
                    "do wal replay: interior segment page size mismatch -- stem rejected"
                );
            } else {
                out.truncated = true;
            }
            break;
        }
        if let Some(wb) = expect_wal_begin {
            if s.wal_begin != wb {
                if later(ei) {
                    out.corrupt += 1;
                    tracing::error!(
                        tenant = %tenant, class = %class_key, stem = %stem,
                        lsn, seg_wal_begin = s.wal_begin, expect_wal_begin = wb,
                        "do wal replay: interior chain link broken -- stem rejected"
                    );
                } else {
                    out.truncated = true;
                }
                break;
            }
        }
        let b: u64 = s.frames.iter().map(|f| f.data.len() as u64).sum();
        if *total_bytes + b > replay_max_bytes {
            // MIG-17c-r3: a configured bound, not corruption. The
            // capped-out seg is committed data whether it sits
            // mid-chain or on the tail.
            out.capped += 1;
            out.cap_at = Some((lsn, *total_bytes));
            break;
        }
        *total_bytes += b;
        expect_wal_begin = Some(s.wal_begin + s.frames.len() as u64);
        expect_lsn += 1;
        out.segs_read += 1;
        if out.page_size == 0 {
            out.page_size = s.page_size;
        }
        for (i, f) in s.frames.into_iter().enumerate() {
            out.frames.push(ChainFrame {
                index: s.wal_begin + i as u64,
                lsn,
                frame: f,
            });
        }
    }
    Ok(out)
}

// ---------- anchor/cut rules shared by restore and export ----------

/// Read the v2 `{B,E}` anchor for a non-genesis baseline. Missing or
/// malformed anchors return `None`; object-store failures remain errors.
fn read_image_anchor(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
    stem: &str,
    writer_epoch: u64,
    snap_seq: u64,
    tenant: &str,
) -> Result<Option<(u64, u64)>, WalErr> {
    // I3/P0-B: anchor v2 {B,E} -- B = boundary below which the
    // image provably covers; E = WAL end at image-taken (>= M).
    let akey = anchor_key(class_key, stem, writer_epoch, snap_seq);
    match of_objstore::block_on_store(store.get(&akey)) {
        Ok(Some(o)) if o.body.len() == 17 && o.body[0] == 2 => Ok(Some((
            u64::from_be_bytes(o.body[1..9].try_into().unwrap()),
            u64::from_be_bytes(o.body[9..17].try_into().unwrap()),
        ))),
        Ok(_) => {
            // A chain EXISTS at our label but the anchor is
            // missing/legacy -> cannot prove coverage ->
            // serve the image alone (I3). Acceptable: the
            // image is self-consistent and the chain's
            // coverage boundary is unprovable -- adopting
            // unbound frames could regress the image.
            crate::metrics::registry().inc(
                "of_host_do_wal_replay_anchor_missing_total",
                &[("tenant", tenant)],
                1.0,
            );
            tracing::warn!(
                tenant = %tenant, class = %class_key, stem = %stem,
                epoch = writer_epoch, seq = snap_seq,
                "do wal replay: no v2 anchor for baseline seq -- stem skipped"
            );
            Ok(None)
        }
        Err(e) => Err(WalErr::Store(e)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainCut {
    EmptyBelowFloor,
    StartsAboveFloor { chain_start: u64 },
    NoCommit,
    ShortOfImageEnd { last_commit: u64 },
    Commit { len: usize, frame: u64, lsn: u64 },
}

/// Apply the I3 image floor and cut the collected chain at its last commit.
/// The returned vector is the exact frame sequence to apply for
/// `ChainCut::Commit`; every other verdict applies nothing.
fn cut_chain_at_commit(
    mut frames: Vec<ChainFrame>,
    image_frame: u64,
    image_end: u64,
) -> (Vec<ChainFrame>, ChainCut) {
    // I3: drop every frame below the image boundary, then require
    // the chain to actually CONTAIN the boundary -- a chain that
    // starts past `image_frame` leaves a hole the image does not
    // cover -> never applied.
    frames.retain(|f| f.index >= image_frame);
    if frames.is_empty() {
        return (frames, ChainCut::EmptyBelowFloor);
    }
    if frames[0].index > image_frame {
        let chain_start = frames[0].index;
        return (frames, ChainCut::StartsAboveFloor { chain_start });
    }
    // Apply only through the last commit boundary -- a torn tail
    // is never installed.
    let Some(lc) = frames.iter().rposition(|f| f.frame.commit_db_size != 0) else {
        return (frames, ChainCut::NoCommit);
    };
    // P0-B (I3): the image is a FLOOR. The applied cut must reach
    // >= E (WAL end at image-taken >= image mxFrame) -- a chain cut
    // short inside (B,E) would revert pages the image already
    // holds a NEWER version of -> apply NOTHING for this stem.
    if frames[lc].index + 1 < image_end {
        let last_commit = frames[lc].index;
        return (frames, ChainCut::ShortOfImageEnd { last_commit });
    }
    let cut = ChainCut::Commit {
        len: lc + 1,
        frame: frames[lc].index,
        lsn: frames[lc].lsn,
    };
    frames.truncate(lc + 1);
    (frames, cut)
}

/// Write one selected frame sequence into a staged db image and verify the
/// result. The synthetic segment only carries fields `apply_frames` uses;
/// identity was already re-verified segment-by-segment during the scan.
fn apply_frames_to_image(
    staged: &Path,
    stem: &str,
    writer_epoch: u64,
    page_size: u32,
    frames: Vec<ChainFrame>,
) -> Result<(), WalErr> {
    let apply_seg = Segment {
        database_id: String::new(),
        epoch: writer_epoch,
        lsn: 0,
        prev_lsn: 0,
        page_size,
        wal_begin: 0,
        frames: frames.into_iter().map(|f| f.frame).collect(),
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(staged)
        .map_err(WalErr::Io)?;
    seg::apply_frames(&mut f, &apply_seg)?;
    // P0-4: `Ok(false)` IS a failure -- `?` alone only
    // surfaces the io error, not a failed check.
    if !of_sql::wal::integrity_ok(staged).map_err(|e| WalErr::Integrity(e.to_string()))? {
        return Err(WalErr::Integrity(format!(
            "integrity_check failed for {stem}"
        )));
    }
    // Flush the staged image's data before the caller renames it into
    // place: the parent-directory fsync persists the new name, but a
    // power loss could still drop unsynced data pages of the file.
    f.sync_all().map_err(WalErr::Io)?;
    Ok(())
}

// ---------- single-stem replay for export ----------

/// Replay one stem's uploaded chain onto `staged_db`, which must already
/// hold that object's baseline image when one exists (and may not exist yet
/// for an object first created after the baseline). Unlike restore, a chain
/// break does not reject the committed prefix: export is explicitly a
/// last-readable-state artifact and reports the stop as incomplete.
///
/// `replay_max_bytes` is a hard decoding bound. A cap stop still exports
/// the decodable committed prefix, marked incomplete.
pub struct StemReplayJob<'a> {
    /// Object store holding the uploaded WAL chain and image anchor.
    pub store: &'a Arc<dyn ObjectStore>,
    /// Placement class key that namespaces the stem.
    pub class_key: &'a str,
    /// Single object stem to replay.
    pub stem: &'a str,
    /// Staged image receiving the committed WAL frames.
    pub staged_db: &'a Path,
    /// Baseline placement record the chain must belong to.
    pub baseline: &'a SnapRef,
    /// Epoch of the writer whose segments are adoptable.
    pub writer_epoch: u64,
    /// Hard bound on decoded frame bytes.
    pub replay_max_bytes: u64,
    /// Optional export deadline.
    pub deadline: Option<Instant>,
    /// Tenant label used in logs and metrics.
    pub tenant: &'a str,
}

pub fn replay_stem(job: StemReplayJob<'_>) -> Result<StemReplay, WalErr> {
    let StemReplayJob {
        store,
        class_key,
        stem,
        staged_db,
        baseline,
        writer_epoch,
        replay_max_bytes,
        deadline,
        tenant,
    } = job;
    let mut out = StemReplay::default();
    // I1: segments are adoptable only on top of a baseline the LAST
    // writer committed itself -- and a Final image is already complete.
    if baseline.kind == crate::do_placement_store::SnapKind::Final || baseline.epoch != writer_epoch
    {
        return Ok(out);
    }
    let mut total_bytes = 0u64;
    let scan = scan_stem_chain(
        &ChainScanCtx {
            store,
            class_key,
            stem,
            writer_epoch,
            snap_seq: baseline.seq,
            replay_max_bytes,
            tenant,
        },
        &mut total_bytes,
        deadline,
    )?;
    out.listed = scan.listed;
    let scan_stop = if scan.capped > 0 {
        Some(StemStop::ReplayCap)
    } else if scan.corrupt > 0 {
        Some(StemStop::ChainCorrupt)
    } else if scan.truncated {
        Some(StemStop::ChainTruncated)
    } else {
        None
    };
    if scan.listed == 0 {
        return Ok(out);
    }
    out.stop = scan_stop;
    out.incomplete = scan_stop.is_some();
    check_replay_deadline(deadline)?;
    let Some((image_frame, image_end)) =
        read_image_anchor(store, class_key, stem, writer_epoch, baseline.seq, tenant)?
    else {
        out.stop = Some(StemStop::AnchorMissing);
        out.incomplete = true;
        return Ok(out);
    };
    out.image_frame = Some(image_frame);
    out.image_end = Some(image_end);
    let (frames, cut) = cut_chain_at_commit(scan.frames, image_frame, image_end);
    match cut {
        ChainCut::EmptyBelowFloor | ChainCut::NoCommit => {}
        ChainCut::StartsAboveFloor { .. } => {
            out.stop = Some(StemStop::ChainStartsAboveImage);
            out.incomplete = true;
        }
        ChainCut::ShortOfImageEnd { .. } => {
            out.stop = Some(StemStop::ChainShortOfImageEnd);
            out.incomplete = true;
        }
        ChainCut::Commit { frame, lsn, .. } => {
            out.frames_applied = frames.len();
            check_replay_deadline(deadline)?;
            apply_frames_to_image(staged_db, stem, writer_epoch, scan.page_size, frames)?;
            out.replayed_through_lsn = Some(lsn);
            out.last_commit_frame = Some(frame);
            out.applied = true;
        }
    }
    Ok(out)
}

// ---------- restore-time replay ----------

/// Restore-time replay: apply `writer_epoch` segments on top of the
/// restored baseline in `class_dir`.
///
/// Chain rules (section 6.11, I1-I3):
/// - `Final` baselines adopt NO chain -- the image is complete (the
///   writer had already exited); likewise a baseline committed by a
///   different epoch (`snap.epoch != writer_epoch`) adopts nothing --
///   segments under another epoch's seq are unprovable;
/// - genesis (`baseline = None`) requires the epoch's `{epoch}/0/`
///   chain to contain the full stream; a stem that listed segments
///   but applied zero frames is a dead chain -> `Err` (fail closed --
///   an empty db is NOT an acceptable outcome for a db that had
///   committed data);
/// - non-genesis stems need their per-db `anchor` object -- `B`
///   (the image coverage boundary recorded at the backup's begin);
///   the chain must contain index `B` contiguously and replay
///   applies only frames `>= B` through the last commit;
/// - `database_id`/`epoch` re-verified on decode; post-apply
///   `integrity_check` must return true or the staged file is
///   dropped (baseline preserved, never half-applied).
pub fn replay_for_restore(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
    class_dir: &Path,
    baseline: Option<&SnapRef>,
    writer_epoch: u64,
    replay_max_bytes: u64,
    tenant: &str,
) -> Result<ReplayReport, WalErr> {
    let mut report = ReplayReport::default();
    if let Some(s) = baseline {
        // I1: segments are adoptable only on top of a baseline the
        // LAST writer committed itself -- and a Final image is already
        // complete (writer dead -> nothing could follow it).
        if s.kind == crate::do_placement_store::SnapKind::Final || s.epoch != writer_epoch {
            report.epoch_mismatch = true;
            if s.epoch != writer_epoch {
                tracing::warn!(
                    tenant = %tenant, class = %class_key,
                    snap_epoch = s.epoch, writer_epoch,
                    "do wal replay skipped -- baseline epoch != writer epoch (I1)"
                );
            }
            return Ok(report);
        }
    }
    let snap_seq = baseline.map(|s| s.seq).unwrap_or(0);
    let genesis = baseline.is_none();
    // Stems = union of local *.sqlite files and stems present in the
    // wal listing (a genesis db may exist only as segments).
    let mut stems: BTreeMap<String, bool> = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(class_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if let Some(s) = n.strip_suffix(".sqlite") {
                stems.insert(s.to_string(), true);
            }
        }
    }
    let wpfx = wal_prefix(class_key);
    // RV-R8 #7 + RV-R28 #3: stem discovery enumerates the per-stem
    // "directories" -- NOT a flat list of the whole class prefix. A
    // class can hold >65k WAL keys (every stem x epoch x seq --
    // including not-yet-GC'd old segments): a flat list truncates on
    // S3 and either silently drops instances or fails every restore
    // forever. `list_children` folds keys into `{wpfx}{stem}/`
    // CommonPrefixes -- bounded by the STEM count, not the segment
    // count. Err or truncation still fails closed.
    let stem_page = match of_objstore::block_on_store(store.list_children(&wpfx, "/")) {
        Ok(page) => page,
        Err(e) => return Err(WalErr::Store(e)),
    };
    if stem_page.truncated {
        return Err(WalErr::Store(of_objstore::StoreError::unavailable(
            true,
            "wal stem listing truncated",
        )));
    }
    for cp in &stem_page.common_prefixes {
        // `{wpfx}{stem}/` -- a nested remainder would mean a '/'
        // inside a stem name, which the key layout never produces:
        // ignore rather than replay an unprovable chain.
        let Some(rest) = cp.strip_prefix(&wpfx) else {
            continue;
        };
        let stem = rest.strip_suffix('/').unwrap_or(rest);
        if stem.is_empty() || stem.contains('/') {
            continue;
        }
        stems.insert(stem.to_string(), true);
    }
    for e in &stem_page.entries {
        // Objects directly under `do/{class}/wal/` -- none expected;
        // keep the old stem-discovery semantics for any odd layout.
        if let Some((stem, ep, sq, lsn)) = parse_wal_key(&e.key) {
            if ep == writer_epoch && sq == snap_seq && lsn != u64::MAX {
                stems.insert(stem, true);
            }
        }
    }
    let mut total_bytes = 0u64;
    for stem in stems.keys() {
        report.stems_seen += 1;
        // P0-C: genesis segments (`{epoch}/0/`) are NEVER adoptable
        // -- a fresh WAL's ckpt_seq==0 cannot prove completeness
        // (WAL delete+recreate restarts it), so `{}/0` chains are
        // inherently unverifiable. Warn + metric; never apply, never
        // refuse launch -- flag-off parity (empty dir -> empty db).
        if genesis {
            report.genesis_segments_skipped += 1;
            tracing::warn!(
                tenant = %tenant, class = %class_key, stem = %stem,
                "do wal replay: genesis-era segments present but never adoptable -- serving empty image"
            );
            continue;
        }
        let scan = scan_stem_chain(
            &ChainScanCtx {
                store,
                class_key,
                stem,
                writer_epoch,
                snap_seq,
                replay_max_bytes,
                tenant,
            },
            &mut total_bytes,
            None,
        )?;
        // Loss visibility: listed-but-unadopted segments for THIS
        // stem. Interior-corrupt and capped segs count separately,
        // not as skips.
        report.segs_applied += scan.segs_read;
        report.segs_skipped += scan
            .listed
            .saturating_sub(scan.segs_read)
            .saturating_sub(scan.corrupt + scan.capped);
        report.segs_corrupt += scan.corrupt;
        report.cap_exceeded += scan.capped;
        report.truncated |= scan.truncated;
        if scan.capped > 0 {
            // Not repairable by retry alone -- needs a bigger
            // `doWalReplayMaxBytes` or section 13 chain abandonment.
            report.stems_rejected += 1;
            let (lsn, tb) = scan.cap_at.unwrap_or((0, total_bytes));
            crate::metrics::registry().inc(
                "of_host_do_wal_replay_cap_exceeded_total",
                &[("tenant", tenant)],
                1.0,
            );
            tracing::error!(
                tenant = %tenant, class = %class_key, stem = %stem,
                lsn, total_bytes = tb, cap = replay_max_bytes,
                "do wal replay: replay_max_bytes exceeded -- stem rejected (needs larger cap or chain abandonment; retry alone won't converge)"
            );
            continue;
        }
        if scan.corrupt > 0 {
            // Fail closed: the hole means the chain's tail is
            // unprovable -- adopting the intact prefix would silently
            // drop the missing range, and retry-after-repair is the
            // only honest path. The stem is rejected wholesale (its
            // collected prefix is NOT applied).
            report.stems_rejected += 1;
            crate::metrics::registry().inc(
                "of_host_do_wal_replay_segs_corrupt_total",
                &[("tenant", tenant)],
                scan.corrupt as f64,
            );
            tracing::error!(
                tenant = %tenant, class = %class_key, stem = %stem,
                corrupt = scan.corrupt,
                "do wal replay: interior corrupt segment(s) -- stem rejected (fail closed)"
            );
            continue;
        }
        // RV-R28 #3: a stem with zero segments at our (epoch,
        // snap_seq) label has nothing adoptable -- skip before the
        // anchor read so dead/foreign stems never spam warns or GETs.
        if scan.listed == 0 {
            continue;
        }
        let Some((image_frame, image_end)) =
            read_image_anchor(store, class_key, stem, writer_epoch, snap_seq, tenant)?
        else {
            continue;
        };
        let (frames, cut) = cut_chain_at_commit(scan.frames, image_frame, image_end);
        let (commit_len, commit_frame) = match cut {
            ChainCut::EmptyBelowFloor | ChainCut::NoCommit => continue,
            ChainCut::StartsAboveFloor { chain_start } => {
                // The image covers up to `image_frame` and the chain
                // starts ABOVE it -- the `(image_frame, chain_start)`
                // range exists in neither -> serving the image alone is
                // the only honest restore (I3). Metric + warn expose it.
                report.segs_skipped += 1;
                crate::metrics::registry().inc(
                    "of_host_do_wal_replay_hole_total",
                    &[("tenant", tenant)],
                    1.0,
                );
                tracing::warn!(
                    tenant = %tenant, class = %class_key, stem = %stem,
                    image_frame, chain_start,
                    "do wal replay: chain starts above image boundary -- serving baseline"
                );
                continue;
            }
            ChainCut::ShortOfImageEnd { last_commit } => {
                report.segs_skipped += scan.listed;
                tracing::warn!(
                    tenant = %tenant, class = %class_key, stem = %stem,
                    last_commit, image_end,
                    "do wal replay: chain cut short of image end -- serving baseline"
                );
                continue;
            }
            ChainCut::Commit { len, frame, .. } => (len, frame),
        };
        // Commit position = the applied stream's last commit idx.
        report.last_commit_frame = commit_frame;
        report.frames_applied += commit_len;
        // Stage: copy existing db (or start empty), apply, verify,
        // swap -- baseline stays intact on any failure.
        let dst = class_dir.join(format!("{stem}.sqlite"));
        // Fixed per-class stage name (#418): the suffix the sweep,
        // tombstone purge and transfer sibling contract map through
        // `WAL_REPLAY_STAGE_SUFFIX`. Stems replay sequentially, so
        // one stage dir per class needs no stem in the name. The
        // guard removes the stage on every exit path below -- the
        // fold-journal `continue` and the `?` returns included.
        let stage = class_dir
            .with_extension(crate::do_placement::WAL_REPLAY_STAGE_SUFFIX.trim_start_matches('.'));
        let _ = std::fs::remove_dir_all(&stage);
        let _stage_guard = ReplayStageGuard(stage.clone());
        std::fs::create_dir_all(&stage).map_err(WalErr::Io)?;
        let staged = stage.join(format!("{stem}.sqlite"));
        if dst.exists() {
            // The image may carry a `-wal` (backup-style restore).
            // A raw copy would drop it -> fold it into the main file
            // first; a busy/corrupt journal means the image state is
            // unverifiable -> skip apply, serve the image untouched.
            if Path::new(&format!("{}-wal", dst.display())).exists() {
                match of_sql::wal::fold_journal(&dst) {
                    Ok(true) => {}
                    r => {
                        // MIG-17c: an unfoldable image journal means
                        // the base image can't be proven -- rejecting
                        // is retryable (busy can clear), skipping is
                        // silent loss of every selected frame.
                        report.stems_rejected += 1;
                        match r {
                            Ok(false) => tracing::error!(
                                tenant = %tenant, class = %class_key, stem = %stem,
                                reason = "busy",
                                "do wal replay: destination image journal won't fold -- stem rejected"
                            ),
                            Err(e) => tracing::error!(
                                tenant = %tenant, class = %class_key, stem = %stem,
                                err = %e,
                                "do wal replay: destination image journal won't fold -- stem rejected"
                            ),
                            Ok(true) => unreachable!(),
                        }
                        continue;
                    }
                }
            }
            std::fs::copy(&dst, &staged).map_err(WalErr::Io)?;
        }
        let res = apply_frames_to_image(&staged, stem, writer_epoch, scan.page_size, frames);
        match res {
            Ok(()) => {
                // A stray `-wal`/`-shm` beside dst (image remnant or
                // hot-journal junk) would hot-recover ITS frames over
                // the swapped file -> page-level revert. The swapped
                // main file is already complete; drop journal files
                // before the swap (P0-B hardening).
                let _ = std::fs::remove_file(format!("{}-wal", dst.display()));
                let _ = std::fs::remove_file(format!("{}-shm", dst.display()));
                std::fs::rename(&staged, &dst).map_err(WalErr::Io)?;
                // The replaced image must be durable on disk before the
                // caller may clear the replay-pending marker: otherwise a
                // power loss can keep the marker removal but lose this
                // rename, serving the pre-replay image with no marker to
                // re-run the WAL tail.
                crate::do_snapshot::fsync_dir(class_dir).map_err(WalErr::Io)?;
                report.stems_applied += 1;
            }
            Err(e) => {
                // MIG-17c: counted -- the caller converts this into a
                // typed restore failure (marker stays, retry re-runs)
                // instead of silently serving the older image.
                report.stems_rejected += 1;
                tracing::error!(
                    tenant = %tenant, class = %class_key, stem = %stem, err = %e,
                    "do wal replay rejected db -- stem counted rejected"
                );
            }
        }
        // `_stage_guard` drops here (and on every `?`/`continue`
        // above), removing the now-empty stage dir.
    }
    Ok(report)
}
