"""Tests for the typosquat signal tool.

typosquat compares a package name against a seed list of popular npm names by
edit distance. A name that is one or two edits from a popular name, but not an
exact match, is the classic typosquat / dependency-confusion pattern. This is a
pure function with no network, so the seed list is injected for deterministic
tests.
"""

from signals.base import Signal
from signals.typosquat import typosquat

SEEDS = ["express", "react", "lodash", "chalk", "webpack"]


async def test_typosquat_recognizes_a_known_popular_name():
    signal = await typosquat("express", seeds=SEEDS)

    assert isinstance(signal, Signal)
    assert signal.name == "typosquat"
    assert signal.error is None
    value = signal.value
    assert value["is_known_popular"] is True
    assert value["suspicious"] is False
    assert value["distance"] == 0


async def test_typosquat_flags_a_one_edit_neighbor_of_a_popular_name():
    signal = await typosquat("expresss", seeds=SEEDS)

    value = signal.value
    assert value["is_known_popular"] is False
    assert value["nearest"] == "express"
    assert value["distance"] == 1
    assert value["suspicious"] is True


async def test_typosquat_flags_a_two_edit_neighbor():
    # "reactt" -> "react" is one deletion; use a two-edit case explicitly.
    signal = await typosquat("lodahs", seeds=SEEDS)  # transposition-ish, 2 edits

    value = signal.value
    assert value["nearest"] == "lodash"
    assert value["distance"] == 2
    assert value["suspicious"] is True


async def test_typosquat_reports_a_length_normalized_distance_ratio():
    # distance_ratio = edits / longest name. It gives scoring a length-aware
    # measure so a 2-edit miss on a short name is not treated like one on a long
    # name. "expresss" is one edit from the 7-char "express": 1/8 = 0.125.
    signal = await typosquat("expresss", seeds=SEEDS)

    assert signal.value["distance_ratio"] == 0.125


async def test_typosquat_does_not_flag_a_three_edit_name():
    # Locks the suspicious band at distance <= 2: three edits from "chalk" and
    # far from every other seed must not be flagged.
    signal = await typosquat("chalkxyz", seeds=SEEDS)

    assert signal.value["nearest"] == "chalk"
    assert signal.value["distance"] == 3
    assert signal.value["suspicious"] is False


async def test_typosquat_uses_the_shipped_popular_list_by_default():
    # No injected seeds: proves the real POPULAR_NPM default is wired and non-empty.
    signal = await typosquat("expres")

    assert signal.value["nearest"] == "express"
    assert signal.value["distance"] == 1
    assert signal.value["suspicious"] is True


async def test_typosquat_clears_an_unrelated_name():
    signal = await typosquat("my-internal-company-tool", seeds=SEEDS)

    value = signal.value
    assert value["is_known_popular"] is False
    assert value["suspicious"] is False
    # nearest is still reported for the trace, but the distance is large.
    assert value["distance"] > 2
