"""Tests for the content-addressed on-disk cache.

A published npm version is immutable, so a signal for (ecosystem, package,
version, tool) caches perfectly and forever. The cache is content-addressed:
the same inputs always map to the same file on disk, and different versions
never collide.
"""

from cache import Cache


def test_get_returns_none_for_a_missing_entry(tmp_path):
    cache = Cache(tmp_path)
    assert cache.get("npm", "leftpad", "1.3.0", "registry_metadata") is None


def test_set_then_get_round_trips_the_value(tmp_path):
    cache = Cache(tmp_path)
    value = {"latest_version": "1.3.0", "version_count": 3}

    cache.set("npm", "leftpad", "1.3.0", "registry_metadata", value)

    assert cache.get("npm", "leftpad", "1.3.0", "registry_metadata") == value


def test_same_inputs_map_to_the_same_file(tmp_path):
    cache = Cache(tmp_path)
    cache.set("npm", "leftpad", "1.3.0", "registry_metadata", {"a": 1})

    path_a = cache.path_for("npm", "leftpad", "1.3.0", "registry_metadata")
    path_b = cache.path_for("npm", "leftpad", "1.3.0", "registry_metadata")

    assert path_a == path_b
    assert path_a.exists()


def test_different_versions_do_not_collide(tmp_path):
    cache = Cache(tmp_path)
    cache.set("npm", "leftpad", "1.3.0", "registry_metadata", {"v": "1.3.0"})
    cache.set("npm", "leftpad", "1.2.0", "registry_metadata", {"v": "1.2.0"})

    assert cache.get("npm", "leftpad", "1.3.0", "registry_metadata") == {"v": "1.3.0"}
    assert cache.get("npm", "leftpad", "1.2.0", "registry_metadata") == {"v": "1.2.0"}
