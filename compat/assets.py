import hashlib
import shutil
import tempfile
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
        with urllib.request.urlopen(url, timeout=60) as response, temporary.open("wb") as download:
            shutil.copyfileobj(response, download)
        verify_archive(temporary, sha256)
        temporary.replace(archive)
    finally:
        temporary.unlink(missing_ok=True)
    return archive
