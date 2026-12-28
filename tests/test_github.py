import base64
import json

import httpx
import pytest

from prreview.github import API, GitHubPR
from prreview.repo import RepoError

PATCH = "@@ -1,2 +1,3 @@\n x = 1\n+import os\n y = 2\n"
FILES = [{"filename": "a.py", "status": "modified", "additions": 1, "deletions": 0, "patch": PATCH},
         {"filename": "logo.png", "status": "added", "additions": 0, "deletions": 0}]


def make_client(token="tkn", calls=None, status_override=None):
    calls = calls if calls is not None else []

    def handler(req: httpx.Request):
        calls.append(req)
        p = req.url.path
        if status_override:
            return httpx.Response(status_override)
        if p == "/repos/o/r/pulls/7":
            return httpx.Response(200, json={"head": {"sha": "abc123"}, "title": "t"})
        if p == "/repos/o/r/pulls/7/files":
            page = int(req.url.params.get("page", 1))
            return httpx.Response(200, json=FILES if page == 1 else [])
        if p == "/repos/o/r/contents/a.py":
            assert req.url.params["ref"] == "abc123"
            return httpx.Response(200, json={"type": "file", "content": base64.b64encode(b"x = 1\nimport os\n").decode()})
        if p == "/repos/o/r/pulls/7/reviews" and req.method == "POST":
            return httpx.Response(200, json={"html_url": "https://github.com/o/r/pull/7#review-1"})
        return httpx.Response(404)

    headers = {"Accept": "application/vnd.github+json", "User-Agent": "prreview"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=API, headers=headers, transport=httpx.MockTransport(handler)), calls


def test_files_diff_and_read():
    client, calls = make_client()
    pr = GitHubPR("o/r", 7, token="tkn", client=client)
    files = pr.changed_files()
    assert [f["path"] for f in files] == ["a.py", "logo.png"] and files[1]["binary"] is True
    assert pr.file_diff("a.py") == PATCH
    assert "    2  import os" in pr.read_file("a.py")
    with pytest.raises(RepoError):
        pr.file_diff("other.py")


def test_search_covers_changed_lines_only():
    client, _ = make_client()
    pr = GitHubPR("o/r", 7, token="tkn", client=client)
    assert "a.py: import os" in pr.search("import os")
    assert pr.search("y = 2") == "no matches in changed lines"  # context line, not changed
    with pytest.raises(RepoError):
        pr.search("(unclosed")


def test_publish_sends_inline_comments_on_the_head_commit():
    client, calls = make_client()
    pr = GitHubPR("o/r", 7, token="tkn", client=client)
    res = pr.publish("Summary", [{"path": "a.py", "line": 2, "body": "unused import"}])
    assert res["posted_to"].startswith("https://github.com/")
    post = [c for c in calls if c.method == "POST"][0]
    body = json.loads(post.content)
    assert body["commit_id"] == "abc123" and body["event"] == "COMMENT"
    assert body["comments"] == [{"path": "a.py", "line": 2, "side": "RIGHT", "body": "unused import"}]
    assert post.headers["authorization"] == "Bearer tkn"


def test_publishing_without_a_token_is_refused():
    client, calls = make_client(token=None)
    pr = GitHubPR("o/r", 7, token="", client=client)
    with pytest.raises(RepoError, match="GITHUB_TOKEN"):
        pr.publish("s", [])
    assert not [c for c in calls if c.method == "POST"]


@pytest.mark.parametrize("repo", ["../etc", "a/b/c", "o/r; rm -rf", "no-slash", "o/r?x=1", ""])
def test_repo_name_is_validated(repo):
    with pytest.raises(RepoError):
        GitHubPR(repo, 1, token="x")


def test_path_traversal_refused_for_github_too():
    client, _ = make_client()
    pr = GitHubPR("o/r", 7, token="tkn", client=client)
    for bad in ("../x", "/etc/passwd", "a/../b"):
        with pytest.raises(RepoError):
            pr.read_file(bad)


@pytest.mark.parametrize("status", [401, 403, 404])
def test_api_errors_become_clean_messages(status):
    client, _ = make_client(status_override=status)
    pr = GitHubPR("o/r", 7, token="tkn", client=client)
    with pytest.raises(RepoError):
        pr.changed_files()


def test_default_client_only_talks_to_github_and_does_not_follow_redirects():
    pr = GitHubPR("o/r", 7, token="secret-token")
    assert str(pr.client.base_url).startswith("https://api.github.com")
    assert pr.client.follow_redirects is False  # a redirect to another host must not receive the token
