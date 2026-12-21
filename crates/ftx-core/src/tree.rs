//! Bounded enumeration and validation for native FTX v1 file trees.
use super::{CoreError, MAX_MANIFEST_ENTRIES};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn check_link(meta: &fs::Metadata) -> Result<(), CoreError> {
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    if reparse || meta.file_type().is_symlink() {
        return Err(CoreError::Invalid(
            "links and reparse points are not transferable".into(),
        ));
    }
    Ok(())
}

pub(super) fn regular(path: &Path) -> Result<fs::Metadata, CoreError> {
    let meta = fs::symlink_metadata(path)?;
    check_link(&meta)?;
    if !meta.is_file() {
        return Err(CoreError::Unsupported("expected a regular file".into()));
    }
    Ok(meta)
}

// Check every existing component, including dangling links, before reading
// a resumed target or creating parents below the chosen destination.
pub(super) fn check_destination(root: &Path, relative: &str) -> Result<(), CoreError> {
    let path = ftx_path::validate_relative_path(relative, super::local_platform())?;
    if path.segments[0].to_ascii_lowercase().starts_with(".ftx-part-") {
        return Err(CoreError::Invalid("reserved staging name".into()));
    }
    if path.normalized != relative {
        return Err(CoreError::Invalid("noncanonical destination name".into()));
    }
    let mut current = root.to_path_buf();
    for (i, segment) in path.segments.iter().enumerate() {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                check_link(&meta)?;
                if i + 1 < path.segments.len() && !meta.is_dir() {
                    return Err(CoreError::Invalid(
                        "destination parent is not a directory".into(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Enumerate once and retain only paths. FTX v1 has no empty-directory entry.
pub fn scan_folder(root: &Path) -> Result<(Vec<PathBuf>, Vec<String>), CoreError> {
    let meta = fs::symlink_metadata(root)?;
    check_link(&meta)?;
    if !meta.is_dir() || root.file_name().is_none() {
        return Err(CoreError::Invalid("select one named folder".into()));
    }
    let mut stack = vec![(root.to_path_buf(), String::new())];
    let mut files = Vec::new();
    let mut visited = 0usize;
    while let Some((path, prefix)) = stack.pop() {
        let leaf = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CoreError::Invalid("invalid file name".into()))?;
        let name = format!("{prefix}{leaf}");
        let name = ftx_path::validate_relative_path(&name, ftx_path::Platform::Windows)?.normalized;
        let meta = fs::symlink_metadata(&path)?;
        check_link(&meta)?;
        if meta.is_dir() {
            for item in fs::read_dir(&path)? {
                visited += 1;
                if visited > MAX_MANIFEST_ENTRIES {
                    return Err(CoreError::Invalid("folder exceeds 10,000 entries".into()));
                }
                stack.push((item?.path(), format!("{name}/")));
            }
        } else if meta.is_file() {
            files.push((name, path));
        } else {
            return Err(CoreError::Unsupported("special file in folder".into()));
        }
    }
    if files.is_empty() {
        return Err(CoreError::Invalid("no regular files in this folder".into()));
    }
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let (names, paths): (Vec<_>, Vec<_>) = files.into_iter().unzip();
    ftx_path::validate_path_set(
        names.iter().map(String::as_str),
        ftx_path::Platform::Windows,
    )?;
    Ok((paths, names))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_redirects_and_does_not_create_directories() {
        let root = tempfile::tempdir().unwrap();
        assert!(check_destination(root.path(), ".FTX-part-123").is_err());
        let outside = tempfile::tempdir().unwrap();
        let link = root.path().join("redirect");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        #[cfg(windows)]
        {
            // Junctions need no administrator privileges or developer mode.
            let status = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link)
                .arg(outside.path())
                .status()
                .unwrap();
            assert!(status.success());
        }
        let source = scan_folder(root.path());
        let target = check_destination(root.path(), "redirect/sub/file.txt");
        #[cfg(windows)]
        fs::remove_dir(&link).unwrap();
        assert!(source.is_err());
        assert!(target.is_err());
        assert!(!outside.path().join("sub").exists());
    }
}
