"""Path containment for a directory controlled by the application administrator."""

from pathlib import Path
import re


def safe_file_path(base_dir: str | Path, filename: str) -> Path:
    """Resolve one portable filename and require directory-component containment.

    Reject paths rather than silently removing their components. This detects existing
    symlinks escaping the root, including a sibling with the same name prefix. It does
    not prevent symlink replacement between checking and opening: attackers must not
    have write access to the directory. Use OS-level directory-relative/no-follow file
    operations when that trust assumption cannot hold. This function does not open,
    overwrite, or validate uploaded file content.
    """
    if (not isinstance(filename, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", filename)
            or filename.endswith(".")):
        raise ValueError("Expected one portable filename of at most 120 characters")
    stem = filename.split(".", 1)[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL"} or re.fullmatch(r"(?:COM|LPT)[1-9]", stem):
        raise ValueError("Reserved filename")
    root = Path(base_dir).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Base path must be a directory")
    candidate = (root / filename).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise ValueError("Path escapes the storage directory")
    return candidate
