//! `std::fs::canonicalize` that stays usable by Wireshark's tools on Windows.
//!
//! On Windows `canonicalize` returns a verbatim path (`\\?\C:\dir\file`). tshark and capinfos
//! report such a path as "doesn't exist", so every path that is handed to them goes through here.

use std::io;
use std::path::{Path, PathBuf};

/// `\\?\C:\x` -> `C:\x` and `\\?\UNC\srv\share` -> `\\srv\share`; any other path is unchanged.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let Some(s) = p.to_str() else { return p };
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p
    }
}

/// Absolute, symlink-free path without the Windows verbatim prefix.
pub fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(p).map(strip_verbatim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verbatim_prefix_is_removed() {
        assert_eq!(
            strip_verbatim(PathBuf::from(r"\\?\C:\Users\me\a.pcapng")),
            PathBuf::from(r"C:\Users\me\a.pcapng")
        );
        assert_eq!(
            strip_verbatim(PathBuf::from(r"\\?\UNC\srv\share\a.pcapng")),
            PathBuf::from(r"\\srv\share\a.pcapng")
        );
        assert_eq!(
            strip_verbatim(PathBuf::from("/tmp/a.pcapng")),
            PathBuf::from("/tmp/a.pcapng")
        );
    }
}
