import hashlib
import os

from storage import walk_files


def generate_checksum(version_path: str) -> str:
    '''
    SHA-256 over the relative path and content of every file in a version folder,
    excluding checksum.txt. The CLI computes the same value to detect corrupted downloads.
    '''
    sha256_hash = hashlib.sha256()
    for file_path in walk_files(version_path):
        if os.path.basename(file_path) == "checksum.txt":
            continue
        sha256_hash.update(os.path.relpath(file_path, version_path).encode())
        with open(file_path, "rb") as f:
            while chunk := f.read(8192):
                sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def store_checksum(version_path: str) -> None:
    target = os.path.join(version_path, "checksum.txt")
    if os.path.islink(target):
        os.remove(target)
    with open(target, "w") as f:
        f.write(generate_checksum(version_path))
