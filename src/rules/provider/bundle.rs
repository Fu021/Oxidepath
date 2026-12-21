//! 规则包：从配置目录的 `BundleMRS.7z` 读取规则订阅的初始内容。
//!
//! 本地缓存缺失或无法解析时，带 `path-in-bundle` 的 `file` 和 `http` 订阅先尝试
//! 规则包，再回退到远程下载。归档文件名不区分大小写，包内路径采用 Go `io/fs`
//! 的写法。

use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use sevenz_rust2::{ArchiveReader, Password};

const NAME: &str = "BundleMRS.7z";

fn archive_path(directory: &Path) -> PathBuf {
    let mut names = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_dir()))
        .map(|entry| entry.file_name())
        .collect::<Vec<_>>();
    names.sort();
    names
        .into_iter()
        .find(|name| {
            name.to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(NAME))
        })
        .map_or_else(|| directory.join(NAME), |name| directory.join(name))
}

/// Go `io/fs.ValidPath`：斜杠分隔、无首尾斜杠，元素非空且不是 `.` 或 `..`。
fn valid_path(name: &str) -> bool {
    name == "."
        || name
            .split('/')
            .all(|element| !element.is_empty() && element != "." && element != "..")
}

/// 按 Go `path.Clean` 规范化包内条目名，去掉开头的 `/` 和 `../`。
fn entry_name(name: &str) -> String {
    let name = name.replace('\\', "/");
    let rooted = name.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for element in name.split('/') {
        match element {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            element => parts.push(element),
        }
    }
    let mut cleaned = parts.join("/");
    while let Some(rest) = cleaned.strip_prefix("../") {
        cleaned = rest.to_owned();
    }
    if cleaned == ".." {
        String::new()
    } else {
        cleaned
    }
}

/// 将 1601 年起的 100 纳秒计数转换为系统时间，超出范围时视为缺失。
fn file_time(ticks: u64) -> Option<SystemTime> {
    const UNIX_OFFSET: u64 = 116_444_736_000_000_000;
    let since = |ticks: u64| Duration::from_nanos(ticks.saturating_mul(100));
    match ticks.checked_sub(UNIX_OFFSET) {
        Some(after) => SystemTime::UNIX_EPOCH.checked_add(since(after)),
        None => SystemTime::UNIX_EPOCH.checked_sub(since(UNIX_OFFSET - ticks)),
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// 读取包内文件，返回内容及条目记录的修改时间。
pub(super) fn read(directory: &Path, path: &str) -> io::Result<(Vec<u8>, Option<SystemTime>)> {
    let archive = archive_path(directory);
    let opened = |error: String| invalid(format!("open bundle file error: sevenzip: {error}"));
    let size = std::fs::metadata(&archive)
        .and_then(|metadata| {
            std::fs::File::open(&archive)?;
            Ok(metadata.len())
        })
        .map_err(|error| {
            let errno = crate::logging::go_errno(&error);
            opened(format!(
                "error opening: open {}: {errno}",
                archive.display()
            ))
        })?;
    // Go 的读取器先读 12 字节签名头，再读 20 字节起始头。
    if (12..32).contains(&size) {
        let eof = if size == 12 { "EOF" } else { "unexpected EOF" };
        return Err(opened(format!(
            "error initialising: sevenzip: error reading start header: {eof}"
        )));
    }
    let mut reader = ArchiveReader::open(&archive, Password::empty())
        .map_err(|error| opened(format!("error initialising: {error}")))?;
    if !valid_path(path) {
        return Err(invalid(format!(
            "open path in bundle file error: open {path}: invalid argument"
        )));
    }
    let entry = reader
        .archive()
        .files
        .iter()
        .find(|entry| !entry.is_directory() && entry_name(entry.name()) == path)
        .map(|entry| {
            let modified = entry
                .has_last_modified_date
                .then(|| file_time(u64::from(entry.last_modified_date())))
                .flatten();
            (entry.name().to_owned(), modified)
        });
    let Some((name, modified)) = entry else {
        return Err(invalid(format!(
            "open path in bundle file error: open {path}: file does not exist"
        )));
    };
    let contents = reader
        .read_file(&name)
        .map_err(|error| invalid(format!("read bundle file error: {error}")))?;
    Ok((contents, modified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_go_semantics() {
        assert!(valid_path("rules/cn.mrs"));
        assert!(!valid_path("/rules/cn.mrs"));
        assert!(!valid_path("rules//cn.mrs"));
        assert!(!valid_path("../cn.mrs"));
        assert_eq!(entry_name("\\rules\\.\\cn.mrs"), "rules/cn.mrs");
        assert_eq!(entry_name("../../a/../b"), "b");
        assert_eq!(entry_name("/../a"), "a");
        let time = file_time(116_444_736_000_000_000 + 9_811_731_060_000_000).unwrap();
        assert_eq!(
            time,
            SystemTime::UNIX_EPOCH + Duration::from_secs(981_173_106)
        );
    }
}
