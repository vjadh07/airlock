"""Tests for the shared GitHub URL parser.

npm packages declare their repository in many forms: https, git://, git+ssh,
bare ssh with userinfo, the scp-like git@github.com:owner/repo remote, npm's
github:owner/repo shorthand, and even a bare owner/repo. Every one of these must
resolve to the same (owner, repo), or a legitimate package reads as "repo
missing" -- a false red flag. Non-GitHub hosts resolve to None.
"""

from signals.github import github_owner_repo


def test_parses_a_plain_https_url():
    assert github_owner_repo("https://github.com/stevemao/left-pad") == ("stevemao", "left-pad")


def test_parses_an_ssh_url_with_userinfo():
    assert github_owner_repo("ssh://git@github.com/stevemao/left-pad") == ("stevemao", "left-pad")


def test_parses_the_scp_like_git_remote():
    assert github_owner_repo("git@github.com:stevemao/left-pad.git") == ("stevemao", "left-pad")


def test_parses_the_github_shorthand():
    assert github_owner_repo("github:stevemao/left-pad") == ("stevemao", "left-pad")


def test_parses_a_bare_owner_repo():
    assert github_owner_repo("stevemao/left-pad") == ("stevemao", "left-pad")


def test_strips_dot_git_and_trailing_slash():
    assert github_owner_repo("https://github.com/owner/repo.git/") == ("owner", "repo")


def test_resolves_a_monorepo_subpath_to_its_root_repo():
    url = "https://github.com/babel/babel/tree/main/packages/babel-core"
    assert github_owner_repo(url) == ("babel", "babel")


def test_rejects_a_non_github_host():
    assert github_owner_repo("https://gitlab.com/owner/repo") is None


def test_rejects_a_non_github_shorthand():
    assert github_owner_repo("gitlab:owner/repo") is None


def test_rejects_empty_and_none():
    assert github_owner_repo(None) is None
    assert github_owner_repo("") is None
    assert github_owner_repo("   ") is None
