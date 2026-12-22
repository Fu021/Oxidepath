//! 与 mihomo 一致的文件和目录权限。
//!
//! mihomo 用 `os.WriteFile` 和 `os.MkdirAll` 写订阅缓存、地理数据库等文件：新文件按给定模式减去
//! umask 创建，覆盖已有文件时保留原权限。这里先写临时文件再改名，临时文件按同样的规则设置权限。

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use tempfile::NamedTempFile;

/// 订阅缓存、选择记录和存储等文件的模式，同 mihomo 资源文件与 `cache.db`。
pub(crate) const FILE_MODE: u32 = 0o666;
/// 地理数据库的模式。
pub(crate) const DATABASE_MODE: u32 = 0o644;
/// 写文件时缺失的父目录的模式。
pub(crate) const DIRECTORY_MODE: u32 = 0o755;

/// 文件所在的目录，相对路径没有父目录时为当前目录。
pub(crate) fn parent(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_owned()
}

/// 按 `os.MkdirAll(directory, 0o755)` 创建目录。
pub(crate) fn create_dir_all(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, DIRECTORY_MODE);
    builder.create(directory)
}

/// 在 `path` 的目录中创建临时文件，权限与 mihomo 用 `mode` 写入 `path` 后相同。
pub(crate) fn temporary_for(path: &Path, mode: u32) -> io::Result<NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    let file = builder.tempfile_in(parent(path))?;
    #[cfg(unix)]
    if let Ok(existing) = fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = existing.permissions().mode() & 0o7777;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(file)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn new_files_follow_umask_and_existing_files_keep_mode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.yaml");
        let umask = {
            let probe = temporary_for(&directory.path().join("probe"), 0o777).unwrap();
            0o777 & !probe.as_file().metadata().unwrap().permissions().mode()
        };
        let file = temporary_for(&path, FILE_MODE).unwrap();
        let mode = file.as_file().metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, FILE_MODE & !umask);
        file.persist(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let file = temporary_for(&path, FILE_MODE).unwrap();
        let mode = file.as_file().metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
