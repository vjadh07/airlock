"""Tests for the repo signal tool.

repo takes the repository URL that the registry tool normalized, resolves the
GitHub owner/name, and pulls repo metadata from the GitHub API: stars, age, last
push, whether the repo even exists. A missing or non-GitHub repo on a package
claiming an open-source home is a red flag. Detection is deterministic here, so
HTTP is mocked and the tests are offline.
"""

from signals.base import Signal
from signals.repo import repo

REPO_DOC = {
    "full_name": "stevemao/left-pad",
    "stargazers_count": 1234,
    "created_at": "2015-01-01T00:00:00Z",
    "pushed_at": "2016-03-01T00:00:00Z",
    "archived": False,
    "open_issues_count": 5,
    "fork": False,
}


async def test_repo_resolves_and_normalizes_github_metadata(httpx_mock):
    httpx_mock.add_response(
        url="https://api.github.com/repos/stevemao/left-pad",
        json=REPO_DOC,
    )

    signal = await repo("https://github.com/stevemao/left-pad")

    assert isinstance(signal, Signal)
    assert signal.name == "repo_metadata"
    assert signal.source == "github"
    assert signal.error is None

    value = signal.value
    assert value["is_github"] is True
    assert value["exists"] is True
    assert value["full_name"] == "stevemao/left-pad"
    assert value["stars"] == 1234
    assert value["created_at"] == "2015-01-01T00:00:00Z"
    assert value["pushed_at"] == "2016-03-01T00:00:00Z"
    assert value["archived"] is False
    assert value["open_issues"] == 5


async def test_repo_resolves_a_git_ssh_url_with_userinfo(httpx_mock):
    # npm commonly ships repository URLs like git+ssh://git@github.com/owner/repo.git,
    # which the registry tool normalizes to ssh://git@github.com/owner/repo. The
    # userinfo (git@) must not fool the GitHub host check.
    httpx_mock.add_response(
        url="https://api.github.com/repos/stevemao/left-pad",
        json=REPO_DOC,
    )

    signal = await repo("ssh://git@github.com/stevemao/left-pad")

    assert signal.error is None
    assert signal.value["is_github"] is True
    assert signal.value["exists"] is True
    assert signal.value["full_name"] == "stevemao/left-pad"


async def test_repo_follows_github_redirect_for_a_renamed_repo(httpx_mock):
    # GitHub 301-redirects a renamed/moved repo to its canonical URL. The tool
    # must follow that redirect, or a legitimate renamed repo reads as missing.
    httpx_mock.add_response(
        url="https://api.github.com/repos/stevemao/left-pad",
        status_code=301,
        headers={"Location": "https://api.github.com/repositories/17740831"},
    )
    httpx_mock.add_response(
        url="https://api.github.com/repositories/17740831",
        json=REPO_DOC,
    )

    signal = await repo("https://github.com/stevemao/left-pad")

    assert signal.error is None
    assert signal.value["exists"] is True
    assert signal.value["full_name"] == "stevemao/left-pad"


async def test_repo_flags_a_missing_repository(httpx_mock):
    httpx_mock.add_response(
        url="https://api.github.com/repos/ghost/vanished",
        status_code=404,
        json={"message": "Not Found"},
    )

    signal = await repo("https://github.com/ghost/vanished")

    # A 404 is a finding, not a tool failure: the claimed repo does not exist.
    assert signal.error is None
    assert signal.value["is_github"] is True
    assert signal.value["exists"] is False


async def test_repo_handles_a_non_github_url_without_a_network_call():
    signal = await repo("https://gitlab.com/some/project")

    assert signal.error is None
    assert signal.value["is_github"] is False
    assert signal.value["exists"] is False


async def test_repo_handles_a_missing_repository_url():
    signal = await repo(None)

    assert signal.error is None
    assert signal.value["is_github"] is False
    assert signal.value["exists"] is False


async def test_repo_returns_error_signal_on_network_failure(httpx_mock):
    httpx_mock.add_exception(Exception("connection refused"))

    signal = await repo("https://github.com/stevemao/left-pad")

    assert signal.name == "repo_metadata"
    assert signal.error is not None
    assert signal.value is None
