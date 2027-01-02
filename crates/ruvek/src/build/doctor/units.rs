//! Byte quantities in reports.

/// Bytes in one gibibyte.
pub(crate) const GIB: u64 = 1 << 30;

/// Bytes in one kibibyte, the unit of `/proc/meminfo` and `df -k`.
#[cfg(unix)]
pub(crate) const KIB: u64 = 1 << 10;

/// `bytes` as gibibytes with one decimal, rounded down: `12.5 GiB`.
pub(crate) fn gib(bytes: u64) -> String {
    let tenths = u128::from(bytes) * 10 / u128::from(GIB);
    format!("{}.{} GiB", tenths / 10, tenths % 10)
}

/// Whole gibibytes in `bytes`, rounded down.
#[cfg(test)]
pub(crate) fn whole_gib(bytes: u64) -> u64 {
    bytes / GIB
}

#[cfg(test)]
mod tests {
    use super::{GIB, gib, whole_gib};

    #[test]
    fn formats_one_decimal() {
        assert_eq!(gib(0), "0.0 GiB");
        assert_eq!(gib(GIB / 2), "0.5 GiB");
        assert_eq!(gib(20 * GIB), "20.0 GiB");
        assert_eq!(gib(u64::MAX), "17179869183.9 GiB");
        assert_eq!(whole_gib(3 * GIB - 1), 2);
    }
}
