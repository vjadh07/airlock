"""Tests for the OSV.dev signal tool.

osv queries OSV.dev for advisories affecting an exact (package, version). The
detail that matters most for supply-chain defense is OSV's malware feed: known-
malicious packages carry a "MAL-" advisory id, which is a critical signal. The
tool normalizes the response; scoring weighs it later. Mocked HTTP, offline.
"""

from signals.base import Signal
from signals.osv import osv

OSV_URL = "https://api.osv.dev/v1/query"


async def test_osv_reports_no_known_advisories(httpx_mock):
    httpx_mock.add_response(url=OSV_URL, method="POST", json={})

    signal = await osv("leftpad", "1.3.0")

    assert isinstance(signal, Signal)
    assert signal.name == "osv_advisories"
    assert signal.source == "osv"
    assert signal.error is None
    assert signal.value["vuln_count"] == 0
    assert signal.value["malicious"] is False
    assert signal.value["ids"] == []


async def test_osv_flags_a_known_malicious_advisory(httpx_mock):
    httpx_mock.add_response(
        url=OSV_URL,
        method="POST",
        json={
            "vulns": [
                {"id": "MAL-2024-1234", "summary": "malicious package"},
                {"id": "GHSA-xxxx-yyyy-zzzz", "summary": "prototype pollution"},
            ]
        },
    )

    signal = await osv("evil-pkg", "9.9.9")

    assert signal.error is None
    value = signal.value
    assert value["vuln_count"] == 2
    assert value["malicious"] is True
    assert "MAL-2024-1234" in value["ids"]
    assert "GHSA-xxxx-yyyy-zzzz" in value["ids"]


async def test_osv_flags_malware_classified_as_cwe_506_without_a_mal_id(httpx_mock):
    # The node-ipc@10.1.1 sabotage incident: OSV returns a GHSA advisory with no
    # MAL- id, but database_specific.cwe_ids includes CWE-506 (Embedded Malicious
    # Code). Keying only on the MAL- prefix would miss it — a real false negative.
    httpx_mock.add_response(
        url=OSV_URL,
        method="POST",
        json={
            "vulns": [
                {
                    "id": "GHSA-97m3-w2cp-4xx6",
                    "summary": "Embedded Malicious Code in node-ipc",
                    "database_specific": {"cwe_ids": ["CWE-506", "CWE-94"]},
                }
            ]
        },
    )

    signal = await osv("node-ipc", "10.1.1")

    assert signal.error is None
    assert signal.value["malicious"] is True


async def test_osv_flags_a_mal_id_carried_as_an_alias(httpx_mock):
    httpx_mock.add_response(
        url=OSV_URL,
        method="POST",
        json={
            "vulns": [
                {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["MAL-2024-9999"]}
            ]
        },
    )

    signal = await osv("evil-pkg", "1.0.0")

    assert signal.value["malicious"] is True


async def test_osv_non_malicious_advisories_are_not_flagged_malicious(httpx_mock):
    httpx_mock.add_response(
        url=OSV_URL,
        method="POST",
        json={"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "summary": "ReDoS"}]},
    )

    signal = await osv("some-pkg", "1.0.0")

    assert signal.value["vuln_count"] == 1
    assert signal.value["malicious"] is False


async def test_osv_returns_error_signal_on_network_failure(httpx_mock):
    httpx_mock.add_exception(Exception("connection refused"))

    signal = await osv("leftpad", "1.3.0")

    assert signal.name == "osv_advisories"
    assert signal.error is not None
    assert signal.value is None
