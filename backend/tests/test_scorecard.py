"""Tests for the OpenSSF Scorecard signal tool.

scorecard takes the resolved GitHub repo URL and asks the public OpenSSF
Scorecard API for that project's aggregate security posture score (0-10). Many
packages have no scorecard on file, which is normal, not a failure. The tool
normalizes availability and score; scoring interprets it. Mocked HTTP, offline.
"""

from signals.base import Signal
from signals.scorecard import scorecard


async def test_scorecard_reports_an_available_score(httpx_mock):
    httpx_mock.add_response(
        url="https://api.securityscorecards.dev/projects/github.com/stevemao/left-pad",
        json={
            "score": 6.4,
            "checks": [
                {"name": "Maintained", "score": 10},
                {"name": "Dangerous-Workflow", "score": 10},
            ],
        },
    )

    signal = await scorecard("https://github.com/stevemao/left-pad")

    assert isinstance(signal, Signal)
    assert signal.name == "scorecard"
    assert signal.source == "openssf_scorecard"
    assert signal.error is None
    assert signal.value["available"] is True
    assert signal.value["score"] == 6.4


async def test_scorecard_handles_a_project_with_no_scorecard(httpx_mock):
    httpx_mock.add_response(
        url="https://api.securityscorecards.dev/projects/github.com/ghost/vanished",
        status_code=404,
        json={"error": "not found"},
    )

    signal = await scorecard("https://github.com/ghost/vanished")

    # No scorecard on file is normal, not a tool failure.
    assert signal.error is None
    assert signal.value["available"] is False
    assert signal.value["score"] is None


async def test_scorecard_skips_a_non_github_url_without_a_network_call():
    signal = await scorecard("https://gitlab.com/some/project")

    assert signal.error is None
    assert signal.value["available"] is False
    assert signal.value["score"] is None


async def test_scorecard_returns_error_signal_on_network_failure(httpx_mock):
    httpx_mock.add_exception(Exception("connection refused"))

    signal = await scorecard("https://github.com/stevemao/left-pad")

    assert signal.name == "scorecard"
    assert signal.error is not None
    assert signal.value is None
