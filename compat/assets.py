import hashlib
import shutil
import tempfile
import time
import urllib.request
from pathlib import Path


def verify_archive(path, sha256):
    with path.open("rb") as archive:
        actual = hashlib.file_digest(archive, "sha256").hexdigest()
    if actual != sha256:
        raise ValueError(f"SHA-256 mismatch for {path}: {actual}")


def cached_archive(cache, name, url, sha256):
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / name
    if archive.exists():
        verify_archive(archive, sha256)
        return archive

    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as download:
        temporary = Path(download.name)
    try:
        # ZeroTier 下载站会拒绝 urllib 的默认标识。
        request = urllib.request.Request(
            url, headers={"User-Agent": "Oxidepath-compat/1.0 (+https://github.com/Fu021/Oxidepath)"},
        )
        # CI 网络偶有超时，下载失败时重试两次。
        for attempt in range(3):
            try:
                with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as download:
                    shutil.copyfileobj(response, download)
                break
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(5)
        verify_archive(temporary, sha256)
        temporary.replace(archive)
    finally:
        temporary.unlink(missing_ok=True)
    return archive
