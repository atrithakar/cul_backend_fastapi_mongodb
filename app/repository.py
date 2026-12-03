'''
Fetches a module repository from GitHub and checks it before it enters the module store.
'''
import os
import re
import shutil
import stat
import subprocess

from storage import is_valid_name, is_valid_version, read_json, walk_files
from routers.checksum_utils import store_checksum
from routers.normalize_line_endings import normalize_line_endings

REPO_URL_RE = re.compile(r"https://github\.com/[A-Za-z0-9-]+/([A-Za-z0-9._-]+?)(?:\.git)?/?")


def module_name_from_url(url: str):
    '''Returns the repository name for a valid GitHub repository URL, else None.'''
    match = REPO_URL_RE.fullmatch(url or "")
    if not match or not is_valid_name(match.group(1)):
        return None
    return match.group(1)


def clone(url: str, destination: str) -> None:
    '''Clones without a shell. Symbolic links are checked out as plain text files.'''
    try:
        subprocess.run(
            ["git", "-c", "core.symlinks=false", "clone", "--depth", "1", "--", url, destination],
            check=True, capture_output=True, timeout=120,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (subprocess.SubprocessError, OSError):
        raise ValueError("Error cloning the repository")


def prepare_module(path: str) -> None:
    '''Validates versions.json, normalizes line endings and writes a checksum per version.'''
    if not os.path.isfile(os.path.join(path, "versions.json")):
        raise ValueError("versions.json not found")

    data = read_json(os.path.join(path, "versions.json"))
    try:
        versions = [entry["version"] for entry in data["versions"]]
    except (KeyError, TypeError):
        raise ValueError("versions.json has an invalid 'versions' list")

    if not versions or not all(is_valid_version(v) for v in versions):
        raise ValueError("Every version must be in x.y.z format")
    if data.get("latest") not in versions:
        raise ValueError("'latest' must be one of the listed versions")
    if not all(os.path.isdir(os.path.join(path, v)) for v in versions):
        raise ValueError("Every listed version needs its own folder")

    for file_path in walk_files(path):
        normalize_line_endings(file_path)
    for version in versions:
        store_checksum(os.path.join(path, version))


def remove_tree(path: str) -> None:
    '''Deletes a directory, including the read-only files Git creates on Windows.'''
    def make_writable(func, target, _):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if os.path.isdir(path):
        shutil.rmtree(path, onexc=make_writable)
