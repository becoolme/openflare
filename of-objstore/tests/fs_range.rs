//! FsStore ranged reads: the caller's length never authorizes allocation past
//! the object's remaining bytes, and lengths over the buffered-object bound
//! are rejected before reading.

use of_objstore::{FsStore, ObjectStore, MAX_BUFFERED_OBJECT_BYTES};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

const LARGE_ALLOCATION_BYTES: usize = 32 * 1024 * 1024;
static LARGE_ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

// SAFETY: the allocator is stateless apart from an atomic counter and forwards
// every operation with its original pointer/layout contract to `System`.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= LARGE_ALLOCATION_BYTES {
            LARGE_ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: this forwards the same layout contract to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= LARGE_ALLOCATION_BYTES {
            LARGE_ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: this forwards the same layout contract to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: this forwards the same pointer and layout contract to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn block<T: Send>(f: impl std::future::Future<Output = T> + Send) -> T {
    of_objstore::block_on_store(async move { Ok::<T, ()>(f.await) }).unwrap()
}

#[test]
fn get_range_bounds_allocation_by_object_tail_and_enforces_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let store = FsStore::new(dir.path().to_path_buf()).unwrap();
    block(store.put("w/data.bin", b"abcdef")).unwrap();

    // Warm the shared runtime before measuring, then read a 64 MiB range
    // whose object tail is only four bytes. The result must be the short tail
    // without ever allocating the requested width.
    assert_eq!(
        block(store.get_range("w/data.bin", 0, 1)).unwrap(),
        Some(b"a".to_vec())
    );
    LARGE_ALLOCATIONS.store(0, Ordering::SeqCst);
    let tail = block(store.get_range("w/data.bin", 2, 64 * 1024 * 1024))
        .unwrap()
        .expect("object exists");
    assert_eq!(tail, b"cdef");
    assert_eq!(
        LARGE_ALLOCATIONS.load(Ordering::SeqCst),
        0,
        "the requested length must not allocate past the object tail"
    );

    // Past-end starts are the empty tail, including starts at u64::MAX.
    let empty = block(store.get_range("w/data.bin", u64::MAX, 1))
        .unwrap()
        .expect("object exists");
    assert!(empty.is_empty());

    // The buffered-object bound is a hard reject even when the object is tiny.
    let err = block(store.get_range("w/data.bin", 0, MAX_BUFFERED_OBJECT_BYTES + 1)).unwrap_err();
    match err {
        of_objstore::StoreError::Unavailable { retryable, reason } => {
            assert!(!retryable, "oversized range request is a hard reject");
            assert!(reason.contains("range too large"), "reason: {reason}");
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }
}
