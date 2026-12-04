"""Build the standalone TraceGraph Python sidecar executable with PyInstaller."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent
REPO_ROOT = ENGINE_DIR.parent
BINARIES_DIR = REPO_ROOT / "src-tauri" / "binaries"
TARGET_NAME = "tracegraph-engine-x86_64-pc-windows-msvc.exe"


def build() -> Path:
    BINARIES_DIR.mkdir(parents=True, exist_ok=True)
    dist_dir = ENGINE_DIR / "dist_sidecar"
    work_dir = ENGINE_DIR / "build_sidecar"
    spec_dir = ENGINE_DIR / "build_sidecar_spec"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        "tracegraph-engine",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--paths",
        str(ENGINE_DIR),
        # Dissect dynamically discovers plugins & cstructs at runtime
        "--collect-all",
        "dissect",
        "--collect-all",
        "dissect.shellitem",
        "--collect-all",
        "dissect.ole",
        "--collect-all",
        "flow",
        "--collect-all",
        "fpdf",
        # Uvicorn / FastAPI dynamic imports
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols",
        "--hidden-import",
        "uvicorn.protocols.http",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "uvicorn.protocols.websockets",
        "--hidden-import",
        "uvicorn.protocols.websockets.auto",
        "--hidden-import",
        "uvicorn.lifespan",
        "--hidden-import",
        "uvicorn.lifespan.on",
        str(ENGINE_DIR / "tracegraph_engine" / "__main__.py"),
    ]

    subprocess.run(cmd, check=True)
    built_exe = dist_dir / "tracegraph-engine.exe"
    if not built_exe.exists():
        raise FileNotFoundError(f"Expected PyInstaller output not found: {built_exe}")

    dest_exe = BINARIES_DIR / TARGET_NAME
    shutil.copy2(built_exe, dest_exe)
    print(f"Packaged sidecar written to: {dest_exe}")
    return dest_exe


if __name__ == "__main__":
    build()
