"""Tests for scan_contents.

Static heuristics over the extracted package files: network calls, obfuscation
(eval + large base64/hex blobs), credential/exfil access, and minified code
shipped as source. These are raw evidence booleans with example files, not
verdicts -- scoring weighs them later. Pure/local, offline; no code is executed.
"""

from signals.base import Signal
from signals.scan_contents import scan_contents


def _pkg(tmp_path, files):
    root = tmp_path / "package"
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return str(root)


async def test_clean_package_raises_no_flags(tmp_path):
    pkg = _pkg(tmp_path, {"index.js": "function add(a, b) { return a + b; }\nmodule.exports = add;\n"})

    signal = await scan_contents(pkg)

    assert isinstance(signal, Signal)
    assert signal.name == "scan_contents"
    assert signal.error is None
    assert signal.value["flags"] == []
    assert signal.value["files_scanned"] >= 1


async def test_a_url_in_docs_is_not_a_network_call(tmp_path):
    # A https:// URL in a README or package.json is not code making a network
    # call. Flagging it (as real left-pad did) is a false positive; network
    # detection must key on actual code constructs, not bare URL strings.
    pkg = _pkg(tmp_path, {
        "index.js": "module.exports = 1;\n",
        "README.md": "Docs at https://github.com/stevemao/left-pad\n",
    })

    signal = await scan_contents(pkg)

    assert signal.value["network_calls"] is False
    assert signal.value["flags"] == []


async def test_dts_files_and_dollar_eval_are_not_flagged(tmp_path):
    # Real FPs the reviewer found: WebSocket/fetch() in a .d.ts declaration file,
    # and Puppeteer/Cheerio's .$eval() DOM API matching the eval pattern.
    pkg = _pkg(tmp_path, {
        "types.d.ts": "/** Gets the WebSocket URL, similar to fetch() */\ndeclare const x: number;\n",
        "api.js": "el.$eval('.like', fn);\nmodule.exports = {};\n",
    })

    signal = await scan_contents(pkg)

    assert signal.value["flags"] == []


async def test_flags_environment_dump_and_http_library(tmp_path):
    pkg = _pkg(tmp_path, {
        "a.js": "console.log(JSON.stringify(process.env));\n",
        "b.js": "const axios = require('axios');\n",
    })

    signal = await scan_contents(pkg)

    assert signal.value["credential_access"] is True
    assert signal.value["network_calls"] is True


async def test_flags_obfuscation(tmp_path):
    blob = "QQ==" * 80  # a long base64-looking blob
    pkg = _pkg(tmp_path, {"payload.js": f'eval(atob("{blob}"));\n'})

    signal = await scan_contents(pkg)

    assert signal.value["obfuscation"] is True
    assert "obfuscation" in signal.value["flags"]


async def test_flags_network_and_credential_access(tmp_path):
    src = "const https = require('https');\nhttps.get(process.env.AWS_SECRET_ACCESS_KEY);\n"
    pkg = _pkg(tmp_path, {"steal.js": src})

    signal = await scan_contents(pkg)

    assert signal.value["network_calls"] is True
    assert signal.value["credential_access"] is True


async def test_flags_minified_source(tmp_path):
    pkg = _pkg(tmp_path, {"bundle.js": "var a=1;" + "x".join(["a=a+1"] * 400) + ";\n"})

    signal = await scan_contents(pkg)

    assert signal.value["minified_code"] is True


async def test_skips_unreadable_binary_without_crashing(tmp_path):
    root = tmp_path / "package"
    root.mkdir(parents=True)
    (root / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\xff\xfe\x00\x01binarygarbage")
    (root / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")

    signal = await scan_contents(str(root))

    assert signal.error is None
    assert signal.value["flags"] == []
