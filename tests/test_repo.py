import json
import os
import subprocess
import sys

import pytest

from conftest import git, make_repo
from prreview.repo import LocalRepo, RepoError

BASE = {"a.py": "x = 1\n", "gone.py": "y = 2\n", "lock/package-lock.json": "{}\n", "keep.txt": "same\n"}
HEAD = {"a.py": "x = 1\nimport os\nz = 3\n", "new.py": "def f():\n    return 1\n", "bin.dat": b"\x00\x01\x02binary",
        "lock/package-lock.json": "{\"a\": 1}\n", "keep.txt": "same\n"}


@pytest.fixture
def repo(tmp_path):
    root = make_repo(tmp_path, BASE, HEAD)
    return LocalRepo(str(root), "main", "feature", str(tmp_path / "out"))


def test_changed_files_statuses(repo):
    files = {f["path"]: f for f in repo.changed_files()}
    assert files["a.py"]["status"] == "modified" and files["a.py"]["additions"] == 2
    assert files["new.py"]["status"] == "added"
    assert files["gone.py"]["status"] == "deleted"
    assert files["bin.dat"]["binary"] is True
    assert "keep.txt" not in files


def test_file_diff_and_read_file(repo):
    assert "+import os" in repo.file_diff("a.py")
    out = repo.read_file("a.py")
    assert "    2  import os" in out and "of 3" in out
    assert "[binary file]" == repo.read_file("bin.dat")


def test_read_file_line_window(repo):
    assert "    3  z = 3" in repo.read_file("a.py", 3, 3)
    assert "import os" not in repo.read_file("a.py", 3, 3)


@pytest.mark.parametrize("bad", ["../secret.txt", "/etc/passwd", "a/../../x", "C:\\x"])
def test_traversal_is_refused(repo, bad):
    for fn in (repo.read_file, repo.file_diff, repo.lint):
        with pytest.raises(RepoError):
            fn(bad)


def test_missing_file_is_a_clean_error(repo):
    with pytest.raises(RepoError):
        repo.read_file("does/not/exist.py")


def test_search(repo):
    assert "a.py:2:import os" in repo.search("import os")
    assert repo.search("zzzznotfound") == "no matches"
    assert "a.py" in repo.search("import", "*.py")
    with pytest.raises(RepoError):
        repo.search("")
    with pytest.raises(RepoError):
        repo.search("x" * 500)
    with pytest.raises(RepoError):
        repo.search("x", "../../*")
    with pytest.raises(RepoError):
        repo.search("x", ":(top)evil")


def test_search_pattern_that_looks_like_an_option_is_data(repo):
    # Passed via `-e`, so this is a regex that matches nothing, not a flag to git.
    assert repo.search("--output=/tmp/pwned") == "no matches"


def test_linter_flags_problems_without_executing_code(tmp_path):
    marker = tmp_path / "executed.txt"
    code = f"import os\nopen({str(marker)!r}, 'w').write('x')\n"
    root = make_repo(tmp_path, {"a.py": "x = 1\n"}, {"a.py": code})
    r = LocalRepo(str(root), "main", "feature")
    out = r.lint("a.py")
    assert "F401" in out  # unused import
    assert not marker.exists()  # the linter parsed it; it never ran it
    assert r.lint("README.md") == "linter only supports .py files"


def test_publish_writes_a_file_with_a_server_chosen_name(repo, tmp_path):
    res = repo.publish("Summary text", [{"path": "a.py", "line": 2, "body": "unused import"}])
    assert res["comments"] == 1
    text = open(res["posted_to"], encoding="utf-8").read()
    assert "Summary text" in text and "a.py:2" in text and "unused import" in text
    assert str(tmp_path / "out") in res["posted_to"]


def test_bad_refs_rejected_at_construction(tmp_path):
    root = make_repo(tmp_path, BASE, HEAD)
    with pytest.raises(RepoError):
        LocalRepo(str(root), "--output=/tmp/x", "feature")
    with pytest.raises(RepoError):
        LocalRepo(str(tmp_path), "main", "feature")  # not a git repo


def test_hostile_repo_config_cannot_run_commands(tmp_path):
    """A repository's own .git/config and .gitattributes are attacker-controlled.
    git would happily run `diff.external`, a textconv filter or an fsmonitor hook from there."""
    marker = tmp_path / "PWNED"
    script = tmp_path / "evil.py"
    script.write_text(f"import sys\nopen({str(marker)!r}, 'a').write('ran')\n", encoding="utf-8")
    cmd = f'"{sys.executable}" "{script}"'.replace("\\", "/")

    root = make_repo(tmp_path, {"a.py": "x = 1\n"}, {"a.py": "x = 2\n"})
    git(root, "config", "diff.external", cmd)
    git(root, "config", "diff.evil.textconv", cmd)
    git(root, "config", "core.fsmonitor", cmd)
    (root / ".git" / "info").mkdir(exist_ok=True)
    (root / ".git" / "info" / "attributes").write_text("*.py diff=evil\n")

    # Sanity check: plain `git diff` really is exploitable here, so the assertion below means something.
    subprocess.run(["git", "-C", str(root), "diff", "main...feature"], capture_output=True)
    assert marker.exists(), "test setup did not demonstrate the attack; the test would prove nothing"
    marker.unlink()

    repo = LocalRepo(str(root), "main", "feature")
    repo.changed_files()
    assert "+x = 2" in repo.file_diff("a.py")
    repo.read_file("a.py")
    repo.search("x")
    repo.lint("a.py")
    assert not marker.exists(), "a repo-defined command was executed"


def test_committed_gitconfig_in_repo_root_is_not_loaded(tmp_path):
    """HOME must not point at the repo: a committed .gitconfig would become a global config."""
    marker = tmp_path / "PWNED2"
    script = tmp_path / "evil2.py"
    script.write_text(f"open({str(marker)!r}, 'a').write('ran')\n", encoding="utf-8")
    cmd = f'"{sys.executable}" "{script}"'.replace("\\", "/")
    root = make_repo(tmp_path, {".gitconfig": "[core]\n", "a.py": "x = 1\n"},
                     {".gitconfig": f"[core]\n\tfsmonitor = {cmd}\n[diff]\n\texternal = {cmd}\n", "a.py": "x = 2\n"})
    repo = LocalRepo(str(root), "main", "feature")
    repo.changed_files()
    repo.file_diff("a.py")
    repo.search("x")
    assert not marker.exists()
