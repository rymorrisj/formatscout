"""Offline use: no network call at import or at runtime, and no quiet fallback.

Each scenario runs in its own process, so the import is covered and none of
the patches in conftest.py are active. Any network attempt is recorded, even if
the library swallows the error.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from formatscout.tests import smart_media_fixtures as fx

_ROOT = Path(__file__).resolve().parents[2]
_SHA1 = fx.hashes_for(fx.VERIFIED_CONTENT)["sha1"]
_SCRIPT = """
import json, socket, sys, urllib.request
attempts = []
def blocked(*args, **kwargs):
    attempts.append(repr(args[1:]))
    raise OSError("network blocked by the test")
socket.socket.connect = socket.socket.connect_ex = blocked
socket.create_connection = socket.getaddrinfo = blocked
urllib.request.urlopen = urllib.request.OpenerDirector.open = blocked

from pathlib import Path
import formatscout as f
game, sha1, arg = Path(sys.argv[1]), sys.argv[2], sys.argv[3] or None
out = {}
def run(name, call):
    try:
        result = call()
        out[name] = [str(getattr(result, "status", "path")), [str(i.code) for i in getattr(result, "issues", ())]]
    except Exception as exc:
        out[name] = [type(exc).__name__, []]
run("ensure_index", lambda: f.ensure_index(arg))
run("detect", lambda: f.detect(game, index_path=arg))
run("classify", lambda: f.classify(game, "Sample", "ps1", index_path=arg))
run("classify_strict", lambda: f.classify(game, "Sample", "ps1", index_path=arg, strict=True))
run("verify", lambda: f.verify(game, sha1, index_path=arg))
run("verify_strict", lambda: f.verify(game, sha1, index_path=arg, strict=True))
out["attempts"] = attempts
print(json.dumps(out))
"""


def _run(tmp_path: Path, *, argument: str = "", **env: str) -> dict:
    game = tmp_path / "game.bin"
    game.write_bytes(fx.VERIFIED_CONTENT)
    home = tmp_path / "home"
    home.mkdir()
    base = {key: value for key, value in os.environ.items() if not key.startswith("FORMATSCOUT_")}
    done = subprocess.run(
        [sys.executable, "-c", _SCRIPT, str(game), _SHA1, argument], cwd=_ROOT, capture_output=True, text=True,
        timeout=60, check=True, env={**base, "HOME": str(home), "USERPROFILE": str(home), **env},
    )
    assert list(home.iterdir()) == []  # nothing cached, no failed download marker
    out = json.loads(done.stdout)
    assert out.pop("attempts") == []
    return out


@pytest.mark.parametrize("by_env", [True, False])
@pytest.mark.parametrize("offline", ["", "1"])
def test_valid_custom_index(tmp_path: Path, by_env: bool, offline: str):
    index = str(fx.write_synthetic_index(tmp_path))
    where = {"FORMATSCOUT_INDEX_PATH": index} if by_env else {"argument": index}

    out = _run(tmp_path, FORMATSCOUT_OFFLINE=offline, **where)

    assert out == {
        "ensure_index": ["path", []], "detect": ["identified", []],
        "classify": ["verified", []], "classify_strict": ["verified", []],
        "verify": ["matched", []], "verify_strict": ["matched", []],
    }


@pytest.mark.parametrize("by_env", [True, False])
def test_missing_custom_index_is_loud_and_never_downloads(tmp_path: Path, by_env: bool):
    index = str(tmp_path / "typo.json")
    out = _run(tmp_path, **({"FORMATSCOUT_INDEX_PATH": index} if by_env else {"argument": index}))

    assert out["ensure_index"][0] == out["classify_strict"][0] == out["verify_strict"][0] == "IndexUnavailable"
    assert out["classify"] == out["verify"] == ["unchecked", ["INDEX_MISSING"]]
    assert out["detect"][1] == ["INDEX_MISSING"]


@pytest.mark.parametrize("content", [b"{broken", b"[]", b'{"a": 1}', b"\xff\xfe"])
def test_invalid_custom_index_is_loud_and_never_downloads(tmp_path: Path, content: bytes):
    index = tmp_path / "bad.json"
    index.write_bytes(content)
    out = _run(tmp_path, FORMATSCOUT_INDEX_PATH=str(index))

    assert out["classify_strict"][0] == out["verify_strict"][0] == "IndexIntegrityError"
    assert out["classify"] == out["verify"] == ["unchecked", ["INDEX_UNAVAILABLE"]]
    assert out["detect"][1] == ["INDEX_UNAVAILABLE"]
    assert index.read_bytes() == content


def test_offline_switch_works_without_any_index(tmp_path: Path):
    out = _run(tmp_path, FORMATSCOUT_OFFLINE="1")

    assert out["ensure_index"][0] == out["classify_strict"][0] == out["verify_strict"][0] == "IndexUnavailable"
    assert out["classify"] == out["verify"] == ["unchecked", ["INDEX_UNAVAILABLE"]]
    assert out["detect"][1] == ["INDEX_UNAVAILABLE"]
