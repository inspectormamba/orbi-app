import base64
import subprocess

import pytest

from orbi import ed25519, updater

SEED = bytes(range(32))  # test key only; the real release key never leaves the maintainer's PC


def run(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd,
                          check=True, capture_output=True, text=True).stdout.strip()


def commit_all(repo, msg):
    run(repo, "add", "-A")
    run(repo, "commit", "-q", "-m", msg)


def sign_tag(repo, version, notes="notes", tree_rev="HEAD", bad_files=None):
    files = bad_files if bad_files is not None else updater.tag_tree_files(tree_rev, repo)
    sig = base64.b64encode(ed25519.sign(SEED, updater.signed_message(version, files))).decode()
    run(repo, "tag", "-a", f"v{version}", "-m", f"{notes}\n\nOrbi-Signature: {sig}")


@pytest.fixture
def repos(tmp_path, monkeypatch):
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    checkout = tmp_path / "checkout"
    run(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    run(tmp_path, "init", "-q", "-b", "main", str(work))
    (work / "VERSION").write_text("1.0.0\n")
    (work / "requirements.txt").write_text("x==1\n")
    (work / "orbi").mkdir()
    (work / "orbi" / "__main__.py").write_text("print('one')\n")
    commit_all(work, "first")
    run(work, "remote", "add", "origin", str(origin))
    run(work, "push", "-q", "origin", "main")
    run(tmp_path, "clone", "-q", str(origin), str(checkout))
    monkeypatch.setattr(updater, "PUBLIC_KEY", ed25519.public_key(SEED))
    monkeypatch.setattr(updater, "ROOT", checkout)
    monkeypatch.setattr(updater, "RUNNING", "1.0.0")
    monkeypatch.setattr(updater, "_pip_install", lambda root: None)
    return work, checkout, origin, tmp_path


def publish(work, version, body):
    (work / "VERSION").write_text(f"{version}\n")
    (work / "orbi" / "__main__.py").write_text(body)
    commit_all(work, f"Version {version}")
    sign_tag(work, version)
    run(work, "push", "-q", "origin", "main", "--tags")


def test_sync_installs_signed_tag_and_restarts(repos):
    work, checkout, origin, tmp = repos
    publish(work, "1.1.0", "print('two')\n")
    seen = {}
    res = updater.sync_signed_tag(tmp / "data", 8470, launch_helper=lambda *a: seen.setdefault("called", a))
    assert res["to"] == "1.1.0" and res["from"] == "1.0.0"
    assert (checkout / "VERSION").read_text().strip() == "1.1.0"
    assert (checkout / "orbi" / "__main__.py").read_text() == "print('two')\n"
    assert run(checkout, "rev-parse", "HEAD") == run(checkout, "rev-parse", "v1.1.0^{commit}")
    assert run(checkout, "rev-parse", "--abbrev-ref", "HEAD") == "main"
    assert "called" in seen


def test_sync_does_nothing_when_up_to_date(repos, monkeypatch):
    work, checkout, origin, tmp = repos
    publish(work, "1.1.0", "print('two')\n")
    monkeypatch.setattr(updater, "RUNNING", "1.1.0")
    assert updater.sync_signed_tag(tmp / "data", 8470, launch_helper=lambda *a: None) is None


def test_sync_refuses_tag_signed_over_other_files(repos, monkeypatch):
    work, checkout, origin, tmp = repos
    (work / "VERSION").write_text("1.1.0\n")
    (work / "orbi" / "__main__.py").write_text("print('evil')\n")
    commit_all(work, "Version 1.1.0")
    # sign the files as they were before the change: the tag then doesn't match what it installs
    sign_tag(work, "1.1.0", bad_files=updater.tag_tree_files("HEAD~1", work))
    run(work, "push", "-q", "origin", "main", "--tags")
    with pytest.raises(updater.UpdateError):
        updater.sync_signed_tag(tmp / "data", 8470, launch_helper=lambda *a: None)
    assert (checkout / "VERSION").read_text().strip() == "1.0.0"


def test_sync_refuses_unsigned_tag(repos):
    work, checkout, origin, tmp = repos
    (work / "VERSION").write_text("1.1.0\n")
    commit_all(work, "Version 1.1.0")
    run(work, "tag", "-a", "v1.1.0", "-m", "no signature here")
    run(work, "push", "-q", "origin", "main", "--tags")
    with pytest.raises(updater.UpdateError, match="isn't signed"):
        updater.sync_signed_tag(tmp / "data", 8470, launch_helper=lambda *a: None)


def test_sync_refuses_local_changes(repos):
    work, checkout, origin, tmp = repos
    publish(work, "1.1.0", "print('two')\n")
    (checkout / "orbi" / "__main__.py").write_text("local edit\n")
    with pytest.raises(updater.UpdateError, match="local changes"):
        updater.sync_signed_tag(tmp / "data", 8470, launch_helper=lambda *a: None)
