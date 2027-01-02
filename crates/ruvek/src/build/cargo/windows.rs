use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::mem::{MaybeUninit, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::Path;

const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_ID_INFO: i32 = 18;
const FILE_CASE_SENSITIVE_INFO: i32 = 23;

#[derive(PartialEq, Eq)]
#[repr(C)]
struct FileId {
    volume: u64,
    identifier: [u8; 16],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        handle: RawHandle,
        class: i32,
        info: *mut c_void,
        size: u32,
    ) -> i32;
    fn CompareStringOrdinal(
        first: *const u16,
        first_len: i32,
        second: *const u16,
        second_len: i32,
        ignore_case: i32,
    ) -> i32;
}

fn file_id(file: &File) -> Option<FileId> {
    let mut identity = MaybeUninit::<FileId>::uninit();
    // SAFETY: FILE_ID_INFO writes a volume serial number and 128-bit identifier.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_ID_INFO,
            identity.as_mut_ptr().cast(),
            size_of::<FileId>() as u32,
        )
    };
    (ok != 0).then(|| {
        // SAFETY: a successful call initialized the entire FILE_ID_INFO structure.
        unsafe { identity.assume_init() }
    })
}

pub(super) fn same_file(first: &Path, second: &Path) -> bool {
    let identity = |path| File::open(path).ok().and_then(|file| file_id(&file));
    matches!((identity(first), identity(second)), (Some(first), Some(second)) if first == second)
}

pub(super) fn same_target(first: &Path, second: &Path) -> bool {
    let Some(ancestor) = first.ancestors().find(|path| second.starts_with(path)) else {
        return false;
    };
    let Some(existing) = ancestor.ancestors().find(|path| path.is_dir()) else {
        return false;
    };
    if !case_insensitive(existing) || first.exists() || second.exists() {
        return false;
    }
    match (first.strip_prefix(ancestor), second.strip_prefix(ancestor)) {
        (Ok(first), Ok(second)) => {
            let first: Vec<_> = first.as_os_str().encode_wide().collect();
            let second: Vec<_> = second.as_os_str().encode_wide().collect();
            let (Ok(first_len), Ok(second_len)) =
                (i32::try_from(first.len()), i32::try_from(second.len()))
            else {
                return false;
            };
            const EQUAL: i32 = 2;
            // SAFETY: the lengths describe the two live UTF-16 buffers.
            (unsafe {
                CompareStringOrdinal(first.as_ptr(), first_len, second.as_ptr(), second_len, 1)
            }) == EQUAL
        }
        _ => false,
    }
}

fn case_insensitive(directory: &Path) -> bool {
    let Ok(directory) = OpenOptions::new()
        .read(true)
        .custom_flags(BACKUP_SEMANTICS)
        .open(directory)
    else {
        return false;
    };
    let mut flags = 0_u32;
    // SAFETY: FILE_CASE_SENSITIVE_INFO writes one ULONG to this valid buffer.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            directory.as_raw_handle(),
            FILE_CASE_SENSITIVE_INFO,
            (&mut flags as *mut u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    ok != 0 && flags == 0
}
