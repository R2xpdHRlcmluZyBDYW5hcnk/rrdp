//! The kernel and the polling thread see the same authoritative state.
//! Never cast mmap'd BPF values to references. Every lookup copies one record.
use crate::xdp::{rc, Object};
use anyhow::{ensure, Result};
use libbpf_sys as b;
use std::{
    ffi::CStr,
    marker::PhantomData,
    mem::size_of,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};

pub(super) struct SharedMap<K, V>(OwnedFd, PhantomData<(K, V)>);
impl<K: Copy, V: Copy + Default> SharedMap<K, V> {
    // SAFETY: K,V must be plain integer records with no padding or invalid bit patterns.
    pub(super) unsafe fn open(obj: &Object, name: &CStr) -> Result<Self> {
        let m = obj.map(name)?;
        ensure!(
            b::bpf_map__key_size(m) as usize == size_of::<K>()
                && b::bpf_map__value_size(m) as usize == size_of::<V>()
                && matches!(
                    b::bpf_map__type(m),
                    b::BPF_MAP_TYPE_HASH
                        | b::BPF_MAP_TYPE_ARRAY
                        | b::BPF_MAP_TYPE_LPM_TRIE
                        | b::BPF_MAP_TYPE_LRU_HASH
                ),
            "invalid shared map ABI: {name:?}"
        );
        let fd = BorrowedFd::borrow_raw(rc(b::bpf_map__fd(m))?).try_clone_to_owned()?;
        Ok(Self(fd, PhantomData))
    }
    pub(super) fn get(&self, k: K) -> Result<Option<V>> {
        let mut v = V::default();
        let n = unsafe {
            b::bpf_map_lookup_elem(
                self.0.as_raw_fd(),
                std::ptr::from_ref(&k).cast(),
                std::ptr::from_mut(&mut v).cast(),
            )
        };
        if n == -libc::ENOENT {
            return Ok(None);
        }
        rc(n)?;
        Ok(Some(v))
    }
    pub(super) fn set(&self, k: K, v: V, flags: u32) -> Result<bool> {
        let n = unsafe {
            b::bpf_map_update_elem(
                self.0.as_raw_fd(),
                std::ptr::from_ref(&k).cast(),
                std::ptr::from_ref(&v).cast(),
                flags.into(),
            )
        };
        if n == -libc::EEXIST || n == -libc::ENOENT {
            return Ok(false);
        }
        rc(n)?;
        Ok(true)
    }
    pub(super) fn remove(&self, k: K) -> Result<()> {
        let n =
            unsafe { b::bpf_map_delete_elem(self.0.as_raw_fd(), std::ptr::from_ref(&k).cast()) };
        if n != -libc::ENOENT {
            rc(n)?;
        }
        Ok(())
    }
}
