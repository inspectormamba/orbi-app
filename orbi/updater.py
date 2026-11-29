"""In-app updates from the project's GitHub tags.

A release is a tag like v1.2.0 whose VERSION file says 1.2.0. Updating downloads that tag from
the fixed repository below over HTTPS, backs up the current code, swaps the new code in (keeping
.venv and all data), reinstalls dependencies only if requirements.txt changed, and restarts. A
helper started from the *old* code watches the restart and puts the backup back if the new
version doesn't come up. Git checkouts are never touched: update those with `git pull`.

Releases are signed. scripts/release.py hashes every file in the tagged commit, signs that list
with the project's Ed25519 release key (kept on the maintainer's PC, never on GitHub) and puts the
signature in the tag message. Before installing, the downloaded files are hashed the same way and
checked against PUBLIC_KEY, so someone who takes over the GitHub account still can't ship code.
"""
import base64
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from . import ed25519, osdep

log = logging.getLogger("orbi.updater")

REPO = "inspectormamba/orbi-app"  # fixed on purpose: updates can only ever come from here
ROOT = Path(__file__).resolve().parent.parent
MANAGED_DIRS = ("orbi", "web", "scripts", "tests")  # replaced wholesale on update
SKIP = {".venv", ".git", ".pytest_cache", "__pycache__", ".gitignore"}
MAX_ZIP = 50_000_000
TASK = "Orbi Control"
TRAILER = re.compile(r"^[A-Za-z-]+: \S")  # Co-Authored-By: ..., Signed-off-by: ...
PUBLIC_KEY = bytes.fromhex("8ab2b50b1aa65f5a5e4500d0aa47b09a4ad73caaa4851a87885f2fbb81664af8")
SIGNATURE = re.compile(r"^Orbi-Signature: ([A-Za-z0-9+/]{86}==)\s*$", re.M)


class UpdateError(Exception):
    pass


def current_version() -> str:
    try:
        return (ROOT / "VERSION").read_text("utf-8").strip()
    except OSError:
        return "0.0.0"


RUNNING = current_version()  # what this process started as (the VERSION file changes mid-update)


def parse(v: str):
    """'v1.2.3' or '1.2.3' -> (1, 2, 3); anything else -> None."""
    parts = (v or "").strip().lstrip("v").split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def is_git_checkout() -> bool:
    return (ROOT / ".git").exists()


def _get(url: str, limit: int = 2_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "OrbiControl-updater", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise UpdateError("Download is larger than expected")
    return data


def _get_json(url: str):
    return json.loads(_get(url))


def latest() -> dict | None:
    """The newest vX.Y.Z tag on GitHub, with its commit message as release notes."""
    tags = [t for t in _get_json(f"https://api.github.com/repos/{REPO}/tags?per_page=100") if parse(t.get("name", ""))]
    if not tags:
        return None
    best = max(tags, key=lambda t: parse(t["name"]))
    return {**_info(best["name"]), "notes": release_notes(best)}


def tag_message(tag_name: str) -> str | None:
    """The annotated tag's full message, or None for a lightweight tag."""
    ref = _get_json(f"https://api.github.com/repos/{REPO}/git/ref/tags/{tag_name}")["object"]
    if ref.get("type") != "tag":
        return None
    return _get_json(f"https://api.github.com/repos/{REPO}/git/tags/{ref['sha']}")["message"]


def release_notes(tag: dict) -> str:
    """The annotated tag's message (written for users); else the commit message minus git trailers."""
    try:
        msg = tag_message(tag["name"])
        if msg is not None:
            return SIGNATURE.sub("", msg).strip()[:4000]
        msg = _get_json(f"https://api.github.com/repos/{REPO}/commits/{tag['commit']['sha']}")["commit"]["message"]
        return "\n".join(l for l in msg.splitlines() if not TRAILER.match(l)).strip()[:4000]
    except Exception:  # notes are nice to have
        return ""


def _info(tag_name: str) -> dict:
    v = parse(tag_name)
    return {"version": ".".join(map(str, v)), "tag": tag_name, "zip": f"https://github.com/{REPO}/archive/refs/tags/{tag_name}.zip"}


def check() -> dict:
    cur = current_version()
    out = {"current": cur, "latest": None, "available": False, "notes": "", "git_checkout": is_git_checkout(),
           "checked": time.time(), "error": None}
    try:
        info = latest()
    except Exception as e:
        out["error"] = f"Couldn't reach GitHub: {e}"
        return out
    if info:
        out.update(latest=info["version"], notes=info["notes"], tag=info["tag"], zip=info["zip"],
                   # compare with what this process runs: a newer VERSION file on disk (a git pull, or an
                   # update not yet restarted) still needs a restart to take effect
                   available=parse(info["version"]) > (parse(RUNNING) or (0, 0, 0)))
    return out


def extract(data: bytes, dest: Path, expect_version: str) -> Path:
    """Unpacks a GitHub source zip safely and returns its top folder."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            target = (dest / name).resolve()
            if not str(target).startswith(str(dest.resolve()) + os.sep) and target != dest.resolve():
                raise UpdateError(f"Unsafe path in update: {name}")
        z.extractall(dest)
    tops = [p for p in dest.iterdir() if p.is_dir()]
    if len(tops) != 1:
        raise UpdateError("Unexpected update layout")
    top = tops[0]
    if not (top / "orbi" / "__main__.py").is_file():
        raise UpdateError("Update is missing the app")
    found = (top / "VERSION").read_text("utf-8").strip() if (top / "VERSION").is_file() else ""
    if found != expect_version:
        raise UpdateError(f"Update says it's version {found or '?'}, expected {expect_version}")
    return top


def manifest(files: dict[str, bytes]) -> bytes:
    """What a release signature covers: every file's SHA-256 and path, sorted by path."""
    return "".join(f"{hashlib.sha256(files[k]).hexdigest()}  {k}\n" for k in sorted(files)).encode()


def signed_message(version: str, files: dict[str, bytes]) -> bytes:
    return f"orbi-control release {version}\n".encode() + manifest(files)


def folder_files(folder: Path) -> dict[str, bytes]:
    return {f.relative_to(folder).as_posix(): f.read_bytes() for f in sorted(folder.rglob("*")) if f.is_file()}


def verify_release(folder: Path, version: str, message: str | None):
    """Raises unless `message` (the tag message) carries a valid signature of exactly these files."""
    m = SIGNATURE.search(message or "")
    if not m:
        raise UpdateError(f"Version {version} isn't signed with the project's release key, so it won't be installed")
    if not ed25519.verify(PUBLIC_KEY, signed_message(version, folder_files(folder)), base64.b64decode(m.group(1))):
        raise UpdateError(f"Version {version} doesn't match its signature (it may have been tampered with), so it won't be installed")


def _top_files(folder: Path):
    return [p for p in folder.iterdir() if p.is_file() and p.name not in SKIP]


def _copy_tree_into(src: Path, dst: Path):
    """Makes dst's managed folders and top-level files match src (other files in dst are left alone)."""
    for d in MANAGED_DIRS:
        if (dst / d).exists():
            shutil.rmtree(dst / d)
        if (src / d).is_dir():
            shutil.copytree(src / d, dst / d, ignore=shutil.ignore_patterns("__pycache__"))
    for f in _top_files(src):
        shutil.copy2(f, dst / f.name)


def backup(dest: Path):
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    _copy_tree_into(ROOT, dest)


def _pip_install(root: Path):
    py = osdep.venv_python(root)
    r = subprocess.run([str(py), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", str(root / "requirements.txt")],
                       capture_output=True, text=True, timeout=900, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise UpdateError(f"Installing dependencies failed: {(r.stderr or r.stdout).strip()[-400:]}")


def apply(info: dict, data_dir: Path, port: int, launch_helper=None) -> dict:
    """Installs the given release (from check()). Returns once the files are swapped and the
    restart helper is running; the caller should then exit the app."""
    if is_git_checkout():
        raise UpdateError("This copy is a git checkout. Update it with git pull instead.")
    version = info.get("version") or info["latest"]  # accepts latest() or check() output
    if not parse(version):
        raise UpdateError(f"Bad version {version!r}")
    info = {**info, "version": version, "zip": _info(f"v{version}")["zip"]}  # the URL is always rebuilt from REPO
    work = data_dir / "update"
    log.info("updating %s -> %s", current_version(), version)
    new_root = extract(_get(info["zip"], MAX_ZIP), work / "new", version)
    verify_release(new_root, version, tag_message(f"v{version}"))
    bak = work / "backup"
    backup(bak)
    req = lambda root: (root / "requirements.txt").read_text("utf-8").split()  # ignores CRLF vs LF and blank lines
    req_changed = req(new_root) != req(ROOT)
    try:
        _copy_tree_into(new_root, ROOT)
        if req_changed:
            _pip_install(ROOT)
    except Exception:
        log.exception("update failed; restoring the previous version")
        _copy_tree_into(bak, ROOT)
        if req_changed:
            try:
                _pip_install(ROOT)
            except Exception:
                log.exception("restoring dependencies failed")
        raise
    pending = {"from": current_version_of(bak), "to": info["version"], "ts": time.time()}
    (data_dir / "update-pending.json").write_text(json.dumps(pending), "utf-8")
    (launch_helper or _launch_helper)(data_dir, bak, port, req_changed)
    return pending


def current_version_of(folder: Path) -> str:
    try:
        return (folder / "VERSION").read_text("utf-8").strip()
    except OSError:
        return "0.0.0"


def _launch_helper(data_dir: Path, bak: Path, port: int, req_changed: bool):
    """Start the detached watch-and-rollback helper (PowerShell on Windows, bash on macOS)."""
    version = json.loads((data_dir / "update-pending.json").read_text("utf-8"))["to"]
    osdep.launch_update_helper(root=ROOT, task=TASK, data_dir=data_dir, bak=bak, port=port,
                               req_changed=req_changed, version=version)


# ---- git checkouts: follow the signed release tags ----

def _git(*args, text: bool = True, repo: Path | None = None):
    r = subprocess.run(["git", *args], cwd=repo or ROOT, capture_output=True, timeout=300,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise UpdateError(f"git {args[0]} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
    return r.stdout.decode().strip() if text else r.stdout


def tag_tree_files(tag: str, repo: Path | None = None) -> dict[str, bytes]:
    """Every file in the tag's tree exactly as stored in git (what the release signature covers)."""
    files = {}
    for entry in _git("ls-tree", "-r", "-z", tag, text=False, repo=repo).split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, sha = meta.decode().split()
        if kind != "blob" or mode == "120000":
            raise UpdateError(f"Unsupported entry in {tag} (symlink or submodule): {path.decode()}")
        files[path.decode()] = _git("cat-file", "blob", sha, text=False, repo=repo)
    return files


def sync_signed_tag(data_dir: Path, port: int, launch_helper=None) -> dict | None:
    """For a git checkout: moves main to the newest signed vX.Y.Z tag on origin/main, if it's newer than the
    running version, then restarts the app. Same checks as apply(): the tag must carry a signature of exactly
    the tag's files, made with the key built into this app. Returns what was installed, or None."""
    if not is_git_checkout():
        raise UpdateError("Not a git checkout")
    _git("fetch", "--quiet", "--tags", "origin", "main")
    tags = [t for t in _git("tag", "-l", "v*").split() if parse(t)]
    if not tags:
        return None
    tag = max(tags, key=parse)
    version = tag[1:]
    if parse(version) <= parse(RUNNING):
        return None
    if _git("status", "--porcelain"):
        raise UpdateError("This checkout has local changes, so it isn't synced. Commit or stash them.")
    if subprocess.run(["git", "merge-base", "--is-ancestor", tag, "origin/main"], cwd=ROOT, capture_output=True).returncode:
        raise UpdateError(f"{tag} isn't on origin/main, so it won't be installed")
    new_root = data_dir / "update" / "new"
    if new_root.exists():
        shutil.rmtree(new_root)
    for rel, data in tag_tree_files(tag).items():
        target = (new_root / rel).resolve()
        if not str(target).startswith(str(new_root.resolve()) + os.sep):
            raise UpdateError(f"Unsafe path in {tag}: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    verify_release(new_root, version, _git("tag", "-l", "--format=%(contents)", tag))
    work = data_dir / "update"
    bak = work / "backup"
    backup(bak)
    old_head = _git("rev-parse", "HEAD")
    req = lambda root: (root / "requirements.txt").read_text("utf-8").split()
    req_changed = req(new_root) != req(ROOT)
    log.info("syncing %s -> %s", RUNNING, version)
    _git("checkout", "-q", "main")
    _git("merge", "--ff-only", "-q", tag)  # refuses unless main is an ancestor of the tag: nothing is rewritten
    try:
        if req_changed:
            _pip_install(ROOT)
    except Exception:
        log.exception("dependency install failed; restoring the previous commit")
        _git("reset", "-q", "--hard", old_head)
        raise
    pending = {"from": RUNNING, "to": version, "ts": time.time()}
    (data_dir / "update-pending.json").write_text(json.dumps(pending), "utf-8")
    (launch_helper or _launch_helper)(data_dir, bak, port, req_changed)
    return pending


def record_result(store, data_dir: Path) -> tuple[str, str] | None:
    """Called at startup: logs how the last update went. Returns a (title, message) to notify, if any."""
    pending_f, result_f = data_dir / "update-pending.json", data_dir / "update-result.json"
    if not pending_f.exists():
        try:
            result_f.unlink()  # the helper's "ok" note, written after we'd already logged the update
        except OSError:
            pass
        return None
    try:
        pending = json.loads(pending_f.read_text("utf-8"))
        result = json.loads(result_f.read_text("utf-8-sig")) if result_f.exists() else {}
    except ValueError:
        pending, result = {}, {}
    out = None
    if result.get("rolled_back"):
        store.event("update", f"Update to {pending.get('to')} failed", severity="error",
                    detail=f"The new version didn't start, so {pending.get('from')} was restored.")
        out = ("Update failed", f"Orbi Control {pending.get('to')} didn't start, so the previous version was restored.")
    elif current_version() == pending.get("to"):
        store.event("update", f"Updated to {pending.get('to')}", detail=f"from {pending.get('from')}")
        out = ("Orbi Control updated", f"Now running version {pending.get('to')}.")
    else:
        return None  # still starting up (the helper writes its result after this)
    for f in (pending_f, result_f):
        try:
            f.unlink()
        except OSError:
            pass
    return out
