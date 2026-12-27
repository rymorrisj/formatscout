"""Tests for formatscout.hashing.hash_lookup."""

import json
import os
from pathlib import Path

import pytest

from formatscout.tests import smart_media_fixtures as fx


def _hash_lookup_module():
    from formatscout.hashing import hash_lookup
    return hash_lookup


def _lookup(path: Path, index_path: Path):
    return _hash_lookup_module().lookup(path, index_path)


# ---------------------------------------------------------------------------
# hash_file()
# ---------------------------------------------------------------------------

class TestHashFile:
    def test_matches_fixtures_hashes_for_helper(self, tmp_path: Path):
        path = tmp_path / "content.bin"
        path.write_bytes(fx.VERIFIED_CONTENT)

        result = _hash_lookup_module().hash_file(path)
        expected = fx.hashes_for(fx.VERIFIED_CONTENT)

        assert result.sha1 == expected["sha1"]
        assert result.md5 == expected["md5"]
        assert result.crc32 == expected["crc32"]


# ---------------------------------------------------------------------------
# lookup(), 5-way dispatch: chd path / sha1 / md5 / crc32 / none
# ---------------------------------------------------------------------------

class TestLookupDispatch:
    def test_chd_path_hits_via_embedded_rawsha1(self, tmp_path: Path):
        index_path = fx.write_synthetic_index(tmp_path)
        chd_file = tmp_path / "game.chd"
        chd_file.write_bytes(fx.build_synthetic_chd(fx.CHD_EMBEDDED_SHA1))

        result = _lookup(chd_file, index_path)

        assert result is not None
        assert result.confidence == 1.0
        assert result.platform == "dreamcast"
        assert "CHD embedded rawsha1" in result.reason

    def test_chd_path_with_no_embedded_sha1_returns_none(self, tmp_path: Path):
        """CHD branch taken (suffix == .chd), but extract_embedded_sha1()
        itself returns None (e.g. all-zero rawsha1 field), and must return None
        without falling through to the raw-byte sha1/md5/crc32 tiers, since
        those are meaningless for a compressed CHD container.
        """
        index_path = fx.write_synthetic_index(tmp_path)
        chd_file = tmp_path / "unset.chd"
        buf = bytearray(100)
        buf[0:8] = b"MComprHD"  # magic present, rawsha1 field left all-zero
        chd_file.write_bytes(bytes(buf))

        assert _lookup(chd_file, index_path) is None

    def test_chd_path_with_embedded_sha1_not_in_index_returns_none(self, tmp_path: Path):
        index_path = fx.write_synthetic_index(tmp_path)
        chd_file = tmp_path / "unmatched.chd"
        unknown_sha1 = "a" * 40
        chd_file.write_bytes(fx.build_synthetic_chd(unknown_sha1))

        assert _lookup(chd_file, index_path) is None

    def test_sha1_hit(self, tmp_path: Path):
        index_path = fx.write_synthetic_index(tmp_path)
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.VERIFIED_CONTENT)

        result = _lookup(game_file, index_path)

        assert result is not None
        assert result.confidence == 1.0
        assert result.platform == "ps1"
        assert "sha1 match" in result.reason

    def test_md5_hit(self, tmp_path: Path):
        index_path = fx.write_synthetic_index(tmp_path)
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.CAUTION_MD5_CONTENT)

        result = _lookup(game_file, index_path)

        assert result is not None
        assert result.confidence == 0.85
        assert "md5 match" in result.reason

    def test_crc32_hit(self, tmp_path: Path):
        index_path = fx.write_synthetic_index(tmp_path)
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.CAUTION_CRC32_CONTENT)

        result = _lookup(game_file, index_path)

        assert result is not None
        assert result.confidence == 0.75
        assert "crc32 match" in result.reason

    @pytest.mark.parametrize("content", [fx.CAUTION_MD5_CONTENT, fx.CAUTION_CRC32_CONTENT])
    @pytest.mark.parametrize("size", [None, 41, "40", True])
    def test_weak_hit_needs_a_matching_recorded_size(self, tmp_path: Path, content: bytes, size):
        import json
        raw = fx.build_synthetic_index()
        raw[fx.CAUTION_ENTRY_SHA1]["size"] = size
        index_path = tmp_path / "index.json"
        index_path.write_text(json.dumps(raw), encoding="utf-8")
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(content)

        assert _lookup(game_file, index_path) is None

    def test_no_match_returns_none(self, tmp_path: Path):
        index_path = fx.write_synthetic_index(tmp_path)
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.UNINDEXED_CONTENT)

        assert _lookup(game_file, index_path) is None

    def test_empty_index_returns_none(self, tmp_path: Path):
        index_path = tmp_path / "hash_index.json"
        index_path.write_text("{}", encoding="utf-8")
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.VERIFIED_CONTENT)

        assert _lookup(game_file, index_path) is None


# ---------------------------------------------------------------------------
# load_index(), mtime-keyed cache
# ---------------------------------------------------------------------------

class TestLoadIndexMtimeCache:
    def test_same_mtime_reuses_cached_object_no_reparse(self, tmp_path: Path):
        """Confirmed by object identity: a fresh json.load() on a second call
        would build a brand-new dict, so `is` staying true proves the cached
        tuple was returned rather than the file being reparsed.
        """
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()

        index1, md5_1, crc32_1 = hash_lookup.load_index(index_path)
        index2, md5_2, crc32_2 = hash_lookup.load_index(index_path)

        assert index1 is index2
        assert md5_1 is md5_2
        assert crc32_1 is crc32_2

    def test_changed_mtime_triggers_reparse(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()

        index1, _md5_1, _crc32_1 = hash_lookup.load_index(index_path)

        new_mtime = index_path.stat().st_mtime + 5
        os.utime(index_path, (new_mtime, new_mtime))

        index2, _md5_2, _crc32_2 = hash_lookup.load_index(index_path)

        assert index1 is not index2
        assert index1 == index2  # same content, just re-parsed into a new object

    def test_cache_is_keyed_by_path_value_not_identity(self, tmp_path: Path):
        """Verifies the cache dict is actually keyed on the Path (value
        equality, e.g. Path(str(index_path)) == index_path even though they
        are different objects), not on some other identity such as the
        Path's id() or a wrapper object. A second, distinct-but-equal Path
        instance for the same file must hit the same cache entry.
        """
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()

        index1, _, _ = hash_lookup.load_index(index_path)
        equal_but_distinct_path = Path(str(index_path))
        assert equal_but_distinct_path is not index_path
        assert equal_but_distinct_path == index_path

        index2, _, _ = hash_lookup.load_index(equal_but_distinct_path)

        assert index1 is index2

    def test_cache_holds_one_entry_and_loading_another_path_evicts_the_first(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        first = fx.write_synthetic_index(tmp_path / "a")
        second = fx.write_synthetic_index(tmp_path / "b")
        hash_lookup._index_cache.clear()

        index_a, _, _ = hash_lookup.load_index(first)
        assert list(hash_lookup._index_cache) == [first]

        hash_lookup.load_index(second)
        assert list(hash_lookup._index_cache) == [second]  # the count is 1, not 2

        index_a_again, _, _ = hash_lookup.load_index(first)
        assert list(hash_lookup._index_cache) == [first]
        assert index_a_again is not index_a  # re-parsed after eviction
        assert index_a_again == index_a

    def test_changed_mtime_replaces_the_entry_instead_of_adding_one(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()
        hash_lookup.load_index(index_path)

        new_mtime = index_path.stat().st_mtime + 5
        os.utime(index_path, (new_mtime, new_mtime))
        hash_lookup.load_index(index_path)

        assert list(hash_lookup._index_cache) == [index_path]

    @pytest.mark.parametrize("change", ["size", "mtime"])
    def test_not_cached_when_the_index_changes_across_the_load(self, tmp_path: Path, monkeypatch, change: str):
        """Same rule as the title cache: a file whose mtime or size changed
        while it was read is used for this call but never cached."""
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()
        real_json_loads = hash_lookup.json.loads

        def _load_then_change(text, *args, **kwargs):
            loaded = real_json_loads(text, *args, **kwargs)
            if change == "size":
                with open(index_path, "a", encoding="utf-8") as handle:
                    handle.write(" ")
            else:
                stat = index_path.stat()
                os.utime(index_path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
            return loaded

        monkeypatch.setattr(hash_lookup.json, "loads", _load_then_change)

        index, _md5, _crc32 = hash_lookup.load_index(index_path)

        # The result still comes from the parse in hand, it is just not kept.
        assert index
        assert hash_lookup._index_cache == {}

    def test_unstable_load_keeps_the_previous_entry(self, tmp_path: Path, monkeypatch):
        hash_lookup = _hash_lookup_module()
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        good = fx.write_synthetic_index(tmp_path / "a")
        moving = fx.write_synthetic_index(tmp_path / "b")
        hash_lookup._index_cache.clear()
        hash_lookup.load_index(good)
        real_json_loads = hash_lookup.json.loads

        def _load_then_touch(text, *args, **kwargs):
            loaded = real_json_loads(text, *args, **kwargs)
            stat = moving.stat()
            os.utime(moving, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
            return loaded

        monkeypatch.setattr(hash_lookup.json, "loads", _load_then_touch)
        hash_lookup.load_index(moving)

        assert list(hash_lookup._index_cache) == [good]

    def test_same_mtime_different_size_reparses(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()
        index1, _, _ = hash_lookup.load_index(index_path)

        stat = index_path.stat()
        with open(index_path, "a", encoding="utf-8") as handle:
            handle.write(" ")
        os.utime(index_path, ns=(stat.st_atime_ns, stat.st_mtime_ns))

        index2, _, _ = hash_lookup.load_index(index_path)

        assert index1 is not index2
        assert index1 == index2

    def test_failed_parse_of_another_path_keeps_the_working_entry(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        (tmp_path / "a").mkdir()
        good = fx.write_synthetic_index(tmp_path / "a")
        bad_dir = tmp_path / "b"
        bad_dir.mkdir()
        bad = bad_dir / "hash_index.json"
        bad.write_text("{ not json", encoding="utf-8")
        hash_lookup._index_cache.clear()
        hash_lookup.load_index(good)

        with pytest.raises(hash_lookup.IndexIntegrityError):
            hash_lookup.load_index(bad)

        # The entry that still works is kept until a replacement loads.
        assert list(hash_lookup._index_cache) == [good]

    def test_forget_index_is_safe_for_cached_and_unknown_paths(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        index_path = fx.write_synthetic_index(tmp_path)
        hash_lookup._index_cache.clear()
        hash_lookup.load_index(index_path)

        hash_lookup.forget_index(tmp_path / "never_loaded.json")
        assert list(hash_lookup._index_cache) == [index_path]

        hash_lookup.forget_index(index_path)
        hash_lookup.forget_index(index_path)  # twice is fine
        assert hash_lookup._index_cache == {}

    def test_missing_index_raises_file_not_found(self, tmp_path: Path):
        hash_lookup = _hash_lookup_module()
        missing = tmp_path / "does_not_exist.json"

        with pytest.raises(FileNotFoundError):
            hash_lookup.load_index(missing)


def test_repeated_index_strings_share_one_object(tmp_path: Path):
    from formatscout.hashing import hash_lookup

    entry = {"title": "Same", "platform_name": "Sony - PlayStation", "platform": "ps1", "source": "dat", "size": 1}
    data = {digit * 40: {**entry, "md5": digit * 32, "crc32": digit * 8} for digit in "ab"}
    path = tmp_path / "index.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    index, _md5, _crc32 = hash_lookup.load_index(path)

    assert index == data
    first, second = index.values()
    assert all(first[key] is second[key] for key in ("title", "platform_name", "platform", "source"))
