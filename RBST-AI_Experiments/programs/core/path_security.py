# -*- coding: utf-8 -*-
"""Standalone filesystem path confinement helpers for RBST-AI_Experiments."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Iterable, List, Optional

_EXP_ROOT = Path(__file__).resolve().parent.parent.parent


def get_allowed_roots(extra_roots: Optional[Iterable[str | Path]] = None) -> List[Path]:
    roots = [_EXP_ROOT.resolve(), Path(tempfile.gettempdir()).resolve()]
    env_roots = os.environ.get("SCANNER_ALLOWED_SCAN_ROOTS", "")
    if env_roots:
        for item in env_roots.split(os.pathsep):
            if item.strip():
                roots.append(Path(item.strip()).expanduser().resolve())
    if extra_roots:
        for item in extra_roots:
            roots.append(Path(item).expanduser().resolve())
    return roots


def resolve_safe_path(
    user_path: str | Path,
    must_exist: bool = True,
    extra_roots: Optional[Iterable[str | Path]] = None,
) -> Path:
    target = Path(user_path).expanduser().resolve()
    allowed = get_allowed_roots(extra_roots)
    if not any(target == r or r in target.parents for r in allowed):
        raise ValueError(f"Path outside allowed roots: {target}")
    if must_exist and not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")
    return target


def resolve_safe_output_path(
    user_path: str | Path,
    extra_roots: Optional[Iterable[str | Path]] = None,
) -> Path:
    return resolve_safe_path(user_path, must_exist=False, extra_roots=extra_roots)
