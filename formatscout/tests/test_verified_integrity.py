"""Only a sha1 match with an agreeing size may read as verified.

Each test builds a one entry index, used as a custom index, for a small file.
"""

import hashlib
import json
import zlib
from pathlib import Path

import pytest

from formatscout import classify, detect, verify
from formatscout.tests.builders.chd import MetaEntry, build_chd

_DATA = b"verified integrity sample"
_SHA1 = hashlib.sha1(_DATA).hexdigest()
_MD5 = hashlib.md5(_DATA).hexdigest()
_CRC32 = format(zlib.crc32(_DATA), "08x")
_SIZE = len(_DATA)
_OTHER_SHA1 = "a" * 40


def _index(tmp_path: Path, sha1: str, **fields: object) -> Path:
    path = tmp_path / "index.json"
    entry = {"title": "Sample", "platform_name": "Sony - PlayStation", "platform": "ps1", **fields}
    path.write_text(json.dumps({sha1: entry}), encoding="utf-8")
    return path


def _file(tmp_path: Path, name: str = "sample.bin", data: bytes = _DATA) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _codes(result) -> list[str]:
    return [str(issue.code) for issue in result.issues]


@pytest.mark.parametrize("size", [{"size": _SIZE}, {}, {"size": None}])
def test_sha1_match_is_verified(tmp_path: Path, size: dict):
    index, path = _index(tmp_path, _SHA1, md5=_MD5, crc32=_CRC32, **size), _file(tmp_path)
    result = classify(path, "Sample", "ps1", index_path=index)
    assert (result.status, result.hash_kind, _codes(result)) == ("verified", "sha1", [])
    assert verify(path, _SHA1, index_path=index).status == "matched"
    scan = detect(path, index_path=index)
    assert (scan.status, scan.authoritative, scan.confidence) == ("identified", True, 1.0)


@pytest.mark.parametrize("size", [_SIZE + 1, 0, -1, str(_SIZE), float(_SIZE), True])
def test_sha1_match_with_another_size_is_a_loud_mismatch(tmp_path: Path, caplog, size: object):
    """The md5 and crc32 agree as well, and must not rescue it."""
    index, path = _index(tmp_path, _SHA1, md5=_MD5, crc32=_CRC32, size=size), _file(tmp_path)

    result = classify(path, "Sample", "ps1", index_path=index)
    assert (result.status, result.hash_kind, result.matched_title, result.similarity) == (
        "mismatch", "sha1", "Sample", None,
    )
    assert _codes(result) == ["SIZE_MISMATCH"]
    assert "sha1 match rejected" in caplog.text

    for expected in (_SHA1, _OTHER_SHA1):
        checked = verify(path, expected, index_path=index)
        assert (checked.status, _codes(checked)) == ("mismatched", ["SIZE_MISMATCH"])

    scan = detect(path, index_path=index)
    assert (scan.platform, scan.authoritative, _codes(scan)) == (None, False, ["SIZE_MISMATCH"])
    assert any("sha1 match rejected" in warning for warning in scan.warnings)


@pytest.mark.parametrize("fields, title, platform, status, hash_kind", [
    ({"md5": _MD5}, "Sample", "ps1", "mismatch", None),
    ({"crc32": _CRC32}, "Sample", "ps1", "mismatch", None),
    ({"md5": _MD5}, "Nothing alike", "ps1", "not_in_index", None),
    ({"crc32": _CRC32}, "Nothing alike", "ps1", "not_in_index", None),
    ({"md5": _MD5, "size": _SIZE + 1}, "Nothing alike", "ps1", "not_in_index", None),
    ({"md5": _MD5, "size": _SIZE}, "Nothing alike", "ps2", "not_in_index", None),
    ({"md5": _MD5, "size": _SIZE}, "Sample", None, "not_in_index", None),
    ({"md5": _MD5, "size": _SIZE}, "Sample", "ps1", "caution", "md5"),
    ({"crc32": _CRC32, "size": _SIZE}, "Sample", "ps1", "caution", "crc32"),
    ({"md5": _MD5, "crc32": _CRC32, "size": _SIZE}, "Sample", "ps1", "caution", "md5"),
])
def test_weak_match_is_never_verified(tmp_path: Path, fields, title, platform, status, hash_kind):
    index, path = _index(tmp_path, _OTHER_SHA1, **fields), _file(tmp_path)

    result = classify(path, title, platform, index_path=index)
    assert result.status != "verified"
    assert (result.status, result.hash_kind) == (status, hash_kind)
    for expected in (_SHA1, _OTHER_SHA1):
        assert verify(path, expected, index_path=index).status == "not_in_index"
    scan = detect(path, index_path=index)
    assert scan.authoritative is False and scan.status != "identified"


@pytest.mark.parametrize("tag, status", [(b"DVD ", "caution"), (b"CHT2", "unchecked"), (b"CHGD", "unchecked")])
def test_chd_header_hash_is_never_verified(tmp_path: Path, tag: bytes, status: str):
    """The header hash is indexed, and so are the size, md5 and crc32 of the CHD file."""
    data = build_chd(metadata=(MetaEntry(tag, b"\x00"),), rawsha1=bytes.fromhex(_OTHER_SHA1)).data
    path = _file(tmp_path, "sample.chd", data)
    index = _index(
        tmp_path, _OTHER_SHA1, size=len(data), md5=hashlib.md5(data).hexdigest(), crc32=format(zlib.crc32(data), "08x"),
    )
    assert classify(path, "Sample", "ps1", index_path=index).status == status
    assert verify(path, _OTHER_SHA1, index_path=index).status == "not_in_index"
    assert detect(path, index_path=index).authoritative is False


def test_directory_is_never_verified(tmp_path: Path):
    index = _index(tmp_path, _SHA1, size=_SIZE)
    folder = tmp_path / "Sample"
    folder.mkdir()
    _file(folder)
    assert classify(folder, "Sample", "ps1", index_path=index).status == "unchecked"
    with pytest.raises(OSError):
        verify(folder, _SHA1, index_path=index)
