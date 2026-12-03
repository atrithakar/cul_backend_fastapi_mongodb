'''
All access to the module store on disk goes through this file, so that names and
versions coming from users or from uploaded repositories are validated in one place.
'''
import io
import json
import os
import re
import zipfile

from fastapi import HTTPException

BASE_DIR = "c_cpp_modules"

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def is_valid_name(name) -> bool:
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


def is_valid_version(version) -> bool:
    return isinstance(version, str) and VERSION_RE.fullmatch(version) is not None


def module_dir(name: str, version: str = None) -> str:
    '''Returns the directory of a module or of one of its versions, or raises 404.'''
    if not is_valid_name(name):
        raise HTTPException(status_code=404, detail="Module not found.")
    path = os.path.join(BASE_DIR, name)
    if not os.path.isdir(path):
        raise HTTPException(status_code=404, detail=f"Module '{name}' not found.")
    if version is None:
        return path
    if not is_valid_version(version) or not os.path.isdir(os.path.join(path, version)):
        raise HTTPException(status_code=404, detail=f"Version not found for module '{name}'.")
    return os.path.join(path, version)


def read_json(path: str) -> dict:
    '''Reads a JSON object from a regular file (symbolic links are refused).'''
    if os.path.islink(path) or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail=f"{os.path.basename(path)} is missing.")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (ValueError, OSError):
        raise HTTPException(status_code=500, detail=f"Error reading {os.path.basename(path)}.")
    if not isinstance(data, dict):
        raise HTTPException(status_code=500, detail=f"Invalid {os.path.basename(path)}.")
    return data


def read_versions(name: str) -> dict:
    return read_json(os.path.join(module_dir(name), "versions.json"))


def latest_version(name: str) -> str:
    latest = read_versions(name).get("latest")
    if not is_valid_version(latest):
        raise HTTPException(status_code=500, detail="Invalid 'latest' in versions.json.")
    return latest


def walk_files(root: str):
    '''Yields every regular file below root in a fixed order, skipping .git and symbolic links.'''
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for filename in sorted(files):
            path = os.path.join(current, filename)
            if not os.path.islink(path):
                yield path


def zip_version(name: str, version: str) -> io.BytesIO:
    root = module_dir(name, version)
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for path in walk_files(root):
            archive.write(path, os.path.relpath(path, root))
    stream.seek(0)
    return stream
