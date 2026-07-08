"""Tests for the npm downloads signal tool.

downloads hits the npm downloads range API for the last month, then normalizes
it into weekly/monthly totals plus a recent-vs-prior ratio that later scoring
uses to spot a near-zero package or a suspicious spike. Deterministic detection,
so these tests mock HTTP and run offline.
"""

from signals.base import Signal
from signals.downloads import downloads


def _range_doc(pkg, daily):
    """Build an npm downloads range document from a list of daily counts."""
    return {
        "start": "2026-06-08",
        "end": "2026-07-07",
        "package": pkg,
        "downloads": [
            {"downloads": n, "day": f"2026-06-{i + 1:02d}"} for i, n in enumerate(daily)
        ],
    }


async def test_downloads_normalizes_weekly_and_monthly_totals(httpx_mock):
    # 30 days: sixteen days of 10, then a week of 50, then a week of 100.
    daily = [10] * 16 + [50] * 7 + [100] * 7
    httpx_mock.add_response(
        url="https://api.npmjs.org/downloads/range/last-month/leftpad",
        json=_range_doc("leftpad", daily),
    )

    signal = await downloads("leftpad")

    assert isinstance(signal, Signal)
    assert signal.name == "downloads"
    assert signal.source == "npm_downloads"
    assert signal.error is None

    value = signal.value
    assert value["last_week"] == 700
    assert value["last_month"] == 1210
    # last 7 days (700) over the previous 7 days (350) = 2.0, a doubling.
    assert value["recent_vs_prior_ratio"] == 2.0


async def test_downloads_reports_near_zero(httpx_mock):
    daily = [0] * 28
    httpx_mock.add_response(
        url="https://api.npmjs.org/downloads/range/last-month/brand-new-pkg",
        json=_range_doc("brand-new-pkg", daily),
    )

    signal = await downloads("brand-new-pkg")

    assert signal.error is None
    assert signal.value["last_week"] == 0
    assert signal.value["last_month"] == 0


async def test_downloads_ratio_is_none_without_two_full_weeks(httpx_mock):
    daily = [5] * 5  # only five days of data
    httpx_mock.add_response(
        url="https://api.npmjs.org/downloads/range/last-month/tiny-pkg",
        json=_range_doc("tiny-pkg", daily),
    )

    signal = await downloads("tiny-pkg")

    assert signal.error is None
    assert signal.value["last_week"] == 25
    assert signal.value["recent_vs_prior_ratio"] is None


async def test_downloads_treats_no_stats_404_as_a_zero_finding(httpx_mock):
    # npm returns 404 for a package with no download history yet -- exactly the
    # brand-new package we most want to flag. That is a near-zero finding, not a
    # tool failure, so it must not surface as an error signal.
    httpx_mock.add_response(
        url="https://api.npmjs.org/downloads/range/last-month/just-published",
        status_code=404,
        json={"error": "package just-published not found"},
    )

    signal = await downloads("just-published")

    assert signal.error is None
    assert signal.value["last_week"] == 0
    assert signal.value["last_month"] == 0
    assert signal.value["no_data"] is True


async def test_downloads_marks_a_spike_from_zero(httpx_mock):
    # A brand-new package that goes from no downloads to sudden activity: the
    # ratio cannot be computed (prior week is zero), so a dedicated flag carries
    # the "spike on a brand-new package" signal the brief asks for.
    daily = [0] * 7 + [100] * 7
    httpx_mock.add_response(
        url="https://api.npmjs.org/downloads/range/last-month/spiky-pkg",
        json=_range_doc("spiky-pkg", daily),
    )

    signal = await downloads("spiky-pkg")

    assert signal.error is None
    assert signal.value["recent_vs_prior_ratio"] is None
    assert signal.value["spiked_from_zero"] is True


async def test_downloads_returns_error_signal_on_network_failure(httpx_mock):
    httpx_mock.add_exception(Exception("connection refused"))

    signal = await downloads("leftpad")

    assert signal.name == "downloads"
    assert signal.error is not None
    assert signal.value is None
