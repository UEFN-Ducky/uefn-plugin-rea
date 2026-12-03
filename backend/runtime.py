"""REA's own runtime: a pinned, hash-checked Node and the rea-agents npm package.

Everything lives in one folder next to Ducky's sandbox runtimes; nothing is installed
system-wide. REA 6.x needs Node ^22.23.4 / ^24.22.1, newer than most PCs (and Ducky's
sandbox Node) have, so it brings its own.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import platform
import sys
import tarfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

NODE_VERSION = "24.22.1"
NODE_URL = f"https://nodejs.org/dist/v{NODE_VERSION}/node-v{NODE_VERSION}-win-x64.zip"
NODE_SHA256 = "d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5"
# macOS: nodejs.org's tarball per chip (sha256 from its SHASUMS256.txt)
NODE_MAC_SHA256 = {"arm64": "89c682593d76cd44233fa53b1563264e7de9cbb189cad169135c5b4fadfbc0a7",
                   "x64": "d132557e7ee2b85af08b0c8c34338e65c6430f2238d01f727728ef42dc83b035"}
REA_VERSION = "6.8.0"
# Native decompiling (pseudocode, xrefs): REA's Ghidra provider wants Ghidra 12.1+ and a full
# 64-bit JDK 21+. REA's Windows lane is verified with exactly these two.
GHIDRA_VERSION = "12.1.4"
GHIDRA_URL = ("https://github.com/NationalSecurityAgency/ghidra/releases/download/"
              "Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip")
GHIDRA_SHA256 = "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db"
GHIDRA_DIRNAME = "ghidra_12.1.4_PUBLIC"
JDK_VERSION = "21.0.9+10"
JDK_URL = ("https://github.com/adoptium/temurin21-binaries/releases/download/"
           "jdk-21.0.9%2B10/OpenJDK21U-jdk_x64_windows_hotspot_21.0.9_10.zip")
JDK_SHA256 = "1c67df516e9795c0b09f5714bfe151da2e3cc988082042f5bbb60d75e4e63fb5"
JDK_DIRNAME = "jdk-21.0.9+10"
# Cold Ghidra import of a big binary takes far longer than REA's default startup budget.
GHIDRA_STARTUP_TIMEOUT_MS = 2 * 3600 * 1000

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

# progress(text, percent or None)
Progress = Callable[[str, "float | None"], None]


class Cancelled(Exception):
    """The person cancelled the setup."""


def root() -> Path:
    try:
        from backend.plugin_api import paths
    except ImportError:  # app older than backend.plugin_api
        from backend.sandbox import paths

    return paths.tools_root().parent / "rea"


def node_dir() -> Path:
    return root() / f"node-{NODE_VERSION}"


def node_build() -> tuple[str, str, str]:
    """(url, sha256, folder inside the archive) of the pinned Node for this OS and chip."""
    if sys.platform == "darwin":
        chip = "arm64" if platform.machine().lower() == "arm64" else "x64"
        inner = f"node-v{NODE_VERSION}-darwin-{chip}"
        return f"https://nodejs.org/dist/v{NODE_VERSION}/{inner}.tar.gz", NODE_MAC_SHA256[chip], inner
    return NODE_URL, NODE_SHA256, f"node-v{NODE_VERSION}-win-x64"


def node_bin_dir() -> Path:
    return node_dir() if sys.platform == "win32" else node_dir() / "bin"


def node_exe() -> Path:
    return node_bin_dir() / ("node.exe" if sys.platform == "win32" else "node")


def npm_cli() -> Path:
    lib = node_dir() if sys.platform == "win32" else node_dir() / "lib"
    return lib / "node_modules" / "npm" / "bin" / "npm-cli.js"


def app_dir() -> Path:
    return root() / "app"


def rea_js() -> Path:
    return app_dir() / "node_modules" / "rea-agents" / "scripts" / "rea.mjs"


def ready() -> bool:
    return node_exe().is_file() and rea_js().is_file()


def ghidra_dir() -> Path:
    return root() / GHIDRA_DIRNAME


def jdk_dir() -> Path:
    return root() / JDK_DIRNAME


def ghidra_ready() -> bool:
    return ((ghidra_dir() / "support" / "analyzeHeadless.bat").is_file()
            and (jdk_dir() / "bin" / "javac.exe").is_file())


def provider_env() -> dict:
    """What REA needs to find the Ghidra this plugin installed (empty until it is)."""
    if not ghidra_ready():
        return {}
    return {"GHIDRA_INSTALL_DIR": str(ghidra_dir()), "JAVA_HOME": str(jdk_dir()),
            "REA_ANALYSIS_PROVIDER": "ghidra",
            "REA_GHIDRA_STARTUP_TIMEOUT_MS": str(GHIDRA_STARTUP_TIMEOUT_MS)}


def installed_version() -> str:
    try:
        pkg = json.loads((app_dir() / "node_modules" / "rea-agents" / "package.json").read_text("utf-8"))
        return str(pkg.get("version") or "")
    except (OSError, ValueError):
        return ""


def _env() -> dict:
    env = dict(os.environ)
    env["PATH"] = str(node_bin_dir()) + os.pathsep + env.get("PATH", "")
    env["npm_config_cache"] = str(root() / "npm-cache")
    env["npm_config_update_notifier"] = "false"
    env["NO_COLOR"] = "1"
    env.update(provider_env())
    return env


def _job_handle():
    """One Windows Job Object per app process with KILL_ON_JOB_CLOSE: when Ducky exits or crashes,
    Windows closes the handle and kills every REA process (and the workers they started) in it.
    Kept in sys.modules so a plugin reinstall reuses it instead of dropping runs that are still going."""
    import ctypes
    import types
    from ctypes import wintypes

    holder = sys.modules.setdefault("_ducky_rea_job", types.ModuleType("_ducky_rea_job"))
    if getattr(holder, "handle", None):
        return holder.handle

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = Extended()
    info.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):  # ExtendedLimitInformation
        return None
    holder.handle = job
    return job


def _die_with_app(proc: subprocess.Popen) -> None:
    """Put ``proc`` in the app's kill-on-close job (Windows); its later children join it too."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        job = _job_handle()
        if job:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.AssignProcessToJobObject(job, int(proc._handle))
    except Exception:  # noqa: BLE001 — best effort: Cancel and the timeout still stop it
        pass


def _matches(cmdline: str, needles: tuple[str, ...]) -> bool:
    low = (cmdline or "").lower().replace("/", "\\")
    return all(n.lower().replace("/", "\\") in low for n in needles)


def kill_matching(command: str, target: str) -> list[int]:
    """Stop REA processes (and their workers) running ``command`` on ``target`` that no run owns any more."""
    if sys.platform != "win32" or not command or not target:
        return []
    ps = ("Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | "
          "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                             text=True, encoding="utf-8", errors="replace", timeout=30,
                             creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL).stdout
        rows = json.loads(out or "[]")
    except (subprocess.TimeoutExpired, ValueError, OSError):
        return []
    rows = [rows] if isinstance(rows, dict) else rows or []
    needles = (str(rea_js()), command, target)
    pids = [int(r["ProcessId"]) for r in rows if _matches(r.get("CommandLine") or "", needles)]
    for pid in pids:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True,
                       creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL, timeout=30)
    return pids


def _kill_tree(proc: subprocess.Popen) -> None:
    """REA and npm start worker processes: stop the whole tree, not just the parent."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                       creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL, timeout=30)
    else:
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


def _download(url: str, dest: Path, sha256: str, progress: Progress, cancel: threading.Event,
              lo: float, hi: float, label: str = f"Node {NODE_VERSION}") -> None:
    """Stream ``url`` to ``dest``, checking its SHA-256; percent runs from ``lo`` to ``hi``."""
    digest = hashlib.sha256()
    part = dest.with_suffix(dest.suffix + ".part")
    try:
        with urllib.request.urlopen(url, timeout=60) as resp, open(part, "wb") as out:  # noqa: S310 — pinned https URL
            total = int(resp.headers.get("Content-Length") or 0)
            got = 0
            last = -1
            while True:
                if cancel.is_set():
                    raise Cancelled()
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
                got += len(chunk)
                pct = int(lo + (hi - lo) * got / total) if total else None
                if pct != last:
                    last = pct if pct is not None else last
                    mb = f"{got / 1048576:.0f}" + (f" of {total / 1048576:.0f}" if total else "")
                    progress(f"Downloading {label} ({mb} MB)", pct)
        if digest.hexdigest() != sha256:
            raise RuntimeError(f"The {label} download didn't match its published SHA-256; nothing was installed.")
        os.replace(part, dest)
    finally:
        part.unlink(missing_ok=True)


def _install_zip(url: str, sha256: str, inner: str, dest: Path, label: str,
                 progress: Progress, cancel: threading.Event, lo: float, hi: float) -> None:
    """Download a pinned zip, unpack it beside ``dest`` and move its ``inner`` folder to ``dest``.

    Cancel at any point leaves nothing behind: the zip and the half-unpacked folder go."""
    base = root()
    base.mkdir(parents=True, exist_ok=True)
    zip_path = base / (f"{dest.name}.tar.gz" if url.endswith(".tar.gz") else f"{dest.name}.zip")
    tmp = base / f"{dest.name}.part"
    try:
        _download(url, zip_path, sha256, progress, cancel, lo, lo + (hi - lo) * 0.9, label)
        progress(f"Unpacking {label}…", int(lo + (hi - lo) * 0.92))
        shutil.rmtree(tmp, ignore_errors=True)
        if zip_path.name.endswith(".tar.gz"):
            with tarfile.open(zip_path) as tf:
                tf.extractall(tmp, filter="data")  # refuses absolute and ../ paths, keeps exec bits
        else:
            with zipfile.ZipFile(zip_path) as zf:
                safe = tmp.resolve()
                for m in zf.infolist():
                    if os.path.commonpath([str(safe), str((tmp / m.filename).resolve())]) != str(safe):
                        raise RuntimeError(f"unsafe path in the {label} archive: {m.filename}")
                zf.extractall(tmp)
        if cancel.is_set():
            raise Cancelled()
        shutil.rmtree(dest, ignore_errors=True)
        os.replace(tmp / inner, dest)
    finally:
        zip_path.unlink(missing_ok=True)
        shutil.rmtree(tmp, ignore_errors=True)


def ensure_node(progress: Progress, cancel: threading.Event) -> None:
    if not node_exe().is_file():
        url, sha, inner = node_build()
        _install_zip(url, sha, inner, node_dir(), f"Node {NODE_VERSION}", progress, cancel, 2, 60)


def ensure_ghidra(progress: Progress, cancel: threading.Event) -> None:
    """The native decompiler: a JDK (~200 MB) then Ghidra (~450 MB), both SHA-checked."""
    if sys.platform != "win32":
        raise RuntimeError("The native decompiler installs on Windows only.")
    if not (jdk_dir() / "bin" / "javac.exe").is_file():
        _install_zip(JDK_URL, JDK_SHA256, JDK_DIRNAME, jdk_dir(), f"Java {JDK_VERSION}", progress, cancel, 1, 30)
    if not (ghidra_dir() / "support" / "analyzeHeadless.bat").is_file():
        _install_zip(GHIDRA_URL, GHIDRA_SHA256, GHIDRA_DIRNAME, ghidra_dir(), f"Ghidra {GHIDRA_VERSION}",
                     progress, cancel, 30, 99)


def install_rea(progress: Progress, cancel: threading.Event, version: str = REA_VERSION) -> None:
    app = app_dir()
    app.mkdir(parents=True, exist_ok=True)
    pkg = app / "package.json"
    if not pkg.is_file():
        pkg.write_text('{"name": "ducky-rea-host", "private": true}\n', "utf-8")
    progress(f"Installing REA {version} (a minute or two)…", 62)
    proc = subprocess.Popen(
        [str(node_exe()), str(npm_cli()), "install", "--no-audit", "--no-fund", "--save-exact", f"rea-agents@{version}"],
        cwd=str(app), env=_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL,
    )
    _die_with_app(proc)
    tail: list[str] = []
    reader = threading.Thread(target=lambda: tail.extend(proc.stdout or []), daemon=True)
    reader.start()
    pct = 62.0
    while proc.poll() is None:
        if cancel.wait(1.0):
            _kill_tree(proc)
            raise Cancelled()
        pct = min(95.0, pct + 0.6)  # ponytail: npm prints no progress; a slow creep so it looks alive
        progress(f"Installing REA {version} (a minute or two)…", int(pct))
    reader.join(timeout=5)
    if proc.returncode != 0 or not rea_js().is_file():
        raise RuntimeError("".join(tail).strip()[-1200:] or "npm install failed")


def setup(progress: Progress, cancel: threading.Event, update: bool = False) -> None:
    if sys.platform not in ("win32", "darwin"):
        raise RuntimeError("Reverse Engineer sets up its runtime on Windows and macOS only.")
    ensure_node(progress, cancel)
    if update or not rea_js().is_file():
        install_rea(progress, cancel, "latest" if update else REA_VERSION)


def doctor_ghidra() -> tuple[bool, str]:
    """REA's own check of the installed Ghidra + JDK: (healthy, detail)."""
    out = root() / "doctor.json"
    code, err = run(["doctor", "--json"], out, timeout=300)
    try:
        checks = json.loads(out.read_text("utf-8", "replace")).get("checks") or []
    except (OSError, ValueError, AttributeError):
        return False, (err or f"rea doctor exited {code}")[-400:]
    mine = [c for c in checks if isinstance(c, dict) and str(c.get("name", "")).startswith("ghidra")]
    bad = [c for c in mine if not c.get("ok")]
    if not mine:
        return False, "rea doctor reported no Ghidra check"
    return not bad, "; ".join(f"{c.get('name')}: {c.get('detail') or c.get('classification')}" for c in bad)[:600]


def mcp_command() -> tuple[str, list[str]]:
    return str(node_exe()), [str(rea_js()), "mcp"]


_STEP = re.compile(r"\((\d+)/(\d+)\)")


def _progress_lines(err_path: Path, offset: int, on_progress: Progress) -> int:
    """Read REA's ``{"rea_progress": {...}}`` stderr lines past ``offset``; returns the new offset."""
    try:
        with open(err_path, "rb") as f:
            f.seek(offset)
            chunk = f.read()
    except OSError:
        return offset
    end = chunk.rfind(b"\n") + 1
    for line in chunk[:end].splitlines():
        try:
            msg = (json.loads(line).get("rea_progress") or {}).get("message") or ""
        except (ValueError, AttributeError):
            continue
        if msg:
            m = _STEP.search(msg)
            on_progress(msg[:160], int(100 * int(m[1]) / max(1, int(m[2]))) if m else None)
    return offset + end


def run(args: list[str], out_path: Path, cancel: threading.Event | None = None,
        timeout: float = 3600, on_progress: Progress | None = None) -> tuple[int, str]:
    """One REA CLI call, stdout streamed to ``out_path`` (Evidence can be hundreds of MB).

    Returns (exit code, the last of stderr). Raises Cancelled when ``cancel`` is set.
    ``on_progress(text, percent)`` hears REA's own progress lines."""
    if not ready():
        raise RuntimeError("REA is still setting up: watch the top bar's activity list, or open Reverse Engineer.")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    err_path = out_path.with_suffix(".stderr.txt")
    with open(out_path, "wb") as out, open(err_path, "wb") as err:
        proc = subprocess.Popen(
            [str(node_exe()), str(rea_js()), *args], cwd=str(root()), env=_env(), stdout=out, stderr=err,
            creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL,
        )
        _die_with_app(proc)
        deadline = time.monotonic() + timeout
        seen = 0
        while True:
            try:
                proc.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                pass
            if on_progress is not None:
                seen = _progress_lines(err_path, seen, on_progress)
            stop = cancel is not None and cancel.is_set()
            if stop or time.monotonic() > deadline:
                _kill_tree(proc)
                if stop:
                    raise Cancelled()
                raise subprocess.TimeoutExpired(args, timeout)
    try:
        tail = err_path.read_bytes()[-2000:].decode("utf-8", "replace")
    except OSError:
        tail = ""
    return proc.returncode, tail
