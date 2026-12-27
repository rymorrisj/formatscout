"""Tests for formatscout.classify."""

from pathlib import Path

import pytest

from formatscout.tests import smart_media_fixtures as fx


def _classify(path: Path, title: str, platform: str | None, **kwargs):
    from formatscout.classify import classify
    return classify(path, title, platform, **kwargs)


# ---------------------------------------------------------------------------
# Five dispatch states
# ---------------------------------------------------------------------------

class TestDispatchStates:
    def test_verified_on_sha1_match(self, tmp_path: Path, monkeypatch):
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.VERIFIED_CONTENT)

        result = _classify(game_file, title="irrelevant for this tier", platform="ps1")

        assert result.status == "verified"
        assert result.computed_sha1 == fx.hashes_for(fx.VERIFIED_CONTENT)["sha1"]
        assert result.matched_title is None
        assert result.similarity is None

    def test_caution_on_md5_match(self, tmp_path: Path, monkeypatch):
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.CAUTION_MD5_CONTENT)

        result = _classify(game_file, title="no title match either", platform="ps1")

        assert result.status == "caution"
        assert result.computed_sha1 == fx.hashes_for(fx.CAUTION_MD5_CONTENT)["sha1"]
        assert "md5 match" in result.reason

    def test_caution_on_crc32_match(self, tmp_path: Path, monkeypatch):
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.CAUTION_CRC32_CONTENT)

        result = _classify(game_file, title="no title match either", platform="ps1")

        assert result.status == "caution"
        assert result.computed_sha1 == fx.hashes_for(fx.CAUTION_CRC32_CONTENT)["sha1"]
        assert "crc32 match" in result.reason

    def test_mismatch_on_title_fuzzy_match_above_threshold(self, tmp_path: Path, monkeypatch):
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.UNINDEXED_CONTENT)

        result = _classify(game_file, title=fx.TITLE_QUERY_ABOVE_THRESHOLD, platform="ps1")

        assert result.status == "mismatch"
        assert result.matched_title == fx.TITLE_MATCH_INDEXED_TITLE
        assert result.similarity is not None
        assert result.similarity >= 0.80

    def test_not_in_index_below_title_threshold(self, tmp_path: Path, monkeypatch):
        """Doubles as the below-0.80-threshold test: same query is checked
        against the indexed title from the "mismatch" test above, but this
        one lands under the threshold, so it must fall through to
        not_in_index rather than a weak "mismatch".
        """
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.UNINDEXED_CONTENT)

        result = _classify(game_file, title=fx.TITLE_QUERY_BELOW_THRESHOLD, platform="ps1")

        assert result.status == "not_in_index"
        assert result.matched_title is None
        assert result.similarity is None

    def test_unchecked_on_unreadable_file(self, tmp_path: Path, monkeypatch):
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        missing_file = tmp_path / "does_not_exist.bin"

        result = _classify(missing_file, title="doesn't matter", platform="ps1")

        assert result.status == "unchecked"
        assert result.computed_sha1 is None


class TestWeakHashScope:
    """An md5 or crc32 match counts only with a matching recorded size and in
    the supplied platform, and never reads as verified."""

    @pytest.mark.parametrize("content", [fx.CAUTION_MD5_CONTENT, fx.CAUTION_CRC32_CONTENT])
    @pytest.mark.parametrize("size, platform", [(None, "ps1"), (41, "ps1"), (40, "ps2"), (40, None)])
    def test_out_of_scope_hit_is_ignored(self, tmp_path: Path, content: bytes, size, platform):
        import json
        raw = fx.build_synthetic_index()
        raw[fx.CAUTION_ENTRY_SHA1]["size"] = size
        index_path = tmp_path / "index.json"
        index_path.write_text(json.dumps(raw), encoding="utf-8")
        game_file = tmp_path / "game.bin"
        game_file.write_bytes(content)

        from formatscout.classify import classify
        result = classify(game_file, "no title match either", platform, index_path=index_path)

        assert (result.status, result.hash_kind) == ("not_in_index", None)


# ---------------------------------------------------------------------------
# is_chd carve-out, md5/crc32 tiers must be skipped entirely for .chd
# ---------------------------------------------------------------------------

def _tagged_chd(tag: str | None, rawsha1: str) -> bytes:
    from formatscout.tests.builders.chd import MetaEntry, build_chd
    metadata = (MetaEntry(tag.encode("ascii"), b"\x00"),) if tag else ()
    return build_chd(metadata=metadata, rawsha1=bytes.fromhex(rawsha1)).data


class TestChdCarveOut:
    @pytest.mark.parametrize("version", [1, 3, 4, 6])
    def test_unsupported_version_is_unchecked_even_when_the_title_matches(self, tmp_path: Path, monkeypatch, version):
        """The v5 rawsha1 offset holds an indexed hash and the title matches:
        neither may turn into a caution, verified or mismatch."""
        import struct
        fx.patch_classify_index(monkeypatch, fx.write_synthetic_index(tmp_path))
        data = bytearray(fx.build_synthetic_chd(fx.CHD_EMBEDDED_SHA1))
        struct.pack_into(">I", data, 12, version)
        chd_file = tmp_path / "game.chd"
        chd_file.write_bytes(data)

        result = _classify(chd_file, title=fx.TITLE_QUERY_ABOVE_THRESHOLD, platform="ps1")

        assert result.status == "unchecked"
        assert [issue.code for issue in result.issues] == ["CHD_VERSION_UNSUPPORTED"]
        assert result.computed_sha1 == fx.hashes_for(bytes(data))["sha1"]
        assert (result.hash_kind, result.matched_title) == (None, None)

    def test_caution_via_embedded_rawsha1_claim(self, tmp_path: Path, monkeypatch):
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        chd_file = tmp_path / "game.chd"
        chd_file.write_bytes(fx.build_synthetic_chd(fx.CHD_EMBEDDED_SHA1))

        result = _classify(chd_file, title="irrelevant for this tier", platform="dreamcast")

        # A header rawsha1 is an unchecked claim: caution, never verified.
        assert result.status == "caution"
        assert result.hash_kind == "chd_rawsha1"
        assert [issue.code for issue in result.issues] == ["CLAIM_UNVERIFIED"]
        # computed_sha1 is the file's own real hash, never the embedded one.
        assert result.computed_sha1 != fx.CHD_EMBEDDED_SHA1

    def test_md5_crc32_tiers_skipped_for_chd_even_on_real_collision(self, tmp_path: Path, monkeypatch):
        """A .chd file whose raw bytes are byte-for-byte CAUTION_MD5_CONTENT:
        its real md5 genuinely equals the caution entry's md5 field. Without
        the `if not is_chd:` guard in classify.py, this would return
        "caution". With the guard, the md5/crc32 tiers are skipped outright
        for any .chd (chdman compresses/wraps, so raw-byte md5/crc32 are as
        meaningless as raw-byte sha1 for a CHD, same reasoning as
        hash_lookup.lookup()), so this must fall through past caution.
        """
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        chd_file = tmp_path / "carveout.chd"
        chd_file.write_bytes(fx.CAUTION_MD5_CONTENT)

        # Sanity check the premise: this file's real md5 does equal the
        # caution entry's md5 field, so if the carve-out failed to apply,
        # the assertion below on result.status would catch it.
        assert fx.hashes_for(fx.CAUTION_MD5_CONTENT)["md5"] == fx.build_synthetic_index()[fx.CAUTION_ENTRY_SHA1]["md5"]

        result = _classify(chd_file, title="no title match either", platform="ps1")

        assert result.status == "unchecked"
        assert [issue.code for issue in result.issues] == ["CHD_RAWSHA1_MISSING"]

    @pytest.mark.parametrize("tag", ["CHCD", "CHTR", "CHT2", "CHGD", "CHGT"])
    @pytest.mark.parametrize("indexed", [True, False])
    def test_cd_and_gd_images_are_never_compared(self, tmp_path: Path, monkeypatch, tag: str, indexed: bool):
        """The title matches, and once the header hash is even indexed: still unchecked."""
        fx.patch_classify_index(monkeypatch, fx.write_synthetic_index(tmp_path))
        chd_file = tmp_path / "game.chd"
        chd_file.write_bytes(_tagged_chd(tag, fx.CHD_EMBEDDED_SHA1 if indexed else "ab" * 20))

        result = _classify(chd_file, title=fx.TITLE_QUERY_ABOVE_THRESHOLD, platform="ps1")

        assert (result.status, result.hash_kind, result.matched_title) == ("unchecked", None, None)
        assert [issue.code for issue in result.issues] == ["CHD_NOT_COMPARABLE"]

    @pytest.mark.parametrize("tag, status", [("DVD ", "mismatch"), (None, "unchecked")])
    def test_only_a_dvd_image_can_mismatch(self, tmp_path: Path, monkeypatch, tag: str | None, status: str):
        """A DVD image holds the plain ISO bytes, so its header hash is comparable."""
        fx.patch_classify_index(monkeypatch, fx.write_synthetic_index(tmp_path))
        chd_file = tmp_path / "game.chd"
        chd_file.write_bytes(_tagged_chd(tag, "ab" * 20))

        assert _classify(chd_file, title=fx.TITLE_QUERY_ABOVE_THRESHOLD, platform="ps1").status == status


# ---------------------------------------------------------------------------
# "mismatch must never fire falsely" guarantee, platform=None fail-closed
# ---------------------------------------------------------------------------

class TestMismatchNeverFiresFalsely:
    def test_platform_none_never_produces_mismatch_even_on_exact_title(self, tmp_path: Path, monkeypatch):
        """platform=None with a title that is an *exact* match for an indexed
        title (PLATFORM_NONE_TRAP_TITLE / platform=None entry, see fixtures module).
        classify() must fail closed to not_in_index here, not mismatch.

        This is the specific input shape that would start producing a false
        "mismatch" if fuzzy_title_match()'s `if not title or not platform: return
        None` guard were ever removed: a None platform would then only filter
        hash_index entries down to other platform=None records instead of being
        rejected outright, and platform=None is a large real bucket in
        production (e.g. the unmapped "IBM - PC compatible" DAT, see the
        package README's Current coverage state section), not a rare edge.
        """
        index_path = fx.write_synthetic_index(tmp_path)
        fx.patch_classify_index(monkeypatch, index_path)

        game_file = tmp_path / "game.bin"
        game_file.write_bytes(fx.UNINDEXED_CONTENT)

        result = _classify(game_file, title=fx.PLATFORM_NONE_TRAP_TITLE, platform=None)

        assert result.status == "not_in_index"
        assert result.matched_title is None


# ---------------------------------------------------------------------------
# Cross-platform title fallback: WRONG_PLATFORM, numeric tokens, ties
# ---------------------------------------------------------------------------

def _title_index(tmp_path: Path, titles: list[tuple[str, str]]) -> Path:
    """Index of (title, platform) entries keyed by unrelated sha1s, so only the
    title fallback can match."""
    from formatscout.tests.builders import index as index_builder
    entries = [
        index_builder.IndexEntry(f"{n:040x}", title, platform, "Synthetic Platform")
        for n, (title, platform) in enumerate(titles, start=1)
    ]
    index_dir = tmp_path / "idx"
    index_dir.mkdir()
    return index_builder.write_index_v1(index_dir / "index.json", entries)


def _unindexed_file(tmp_path: Path) -> Path:
    game_file = tmp_path / "game.bin"
    game_file.write_bytes(fx.UNINDEXED_CONTENT)
    return game_file


class TestCrossEraTitleMatch:
    def test_best_match_outside_supplied_platform_reports_wrong_platform(self, tmp_path: Path, monkeypatch):
        fx.patch_classify_index(monkeypatch, fx.write_synthetic_index(tmp_path))

        result = _classify(_unindexed_file(tmp_path), title=fx.TITLE_QUERY_ABOVE_THRESHOLD, platform="ps2")

        assert result.status == "mismatch"
        assert result.matched_title == fx.TITLE_MATCH_INDEXED_TITLE
        assert result.matched_platform == "ps1"
        assert [issue.code for issue in result.issues] == ["WRONG_PLATFORM"]

    def test_best_match_inside_supplied_platform_has_no_wrong_platform(self, tmp_path: Path, monkeypatch):
        fx.patch_classify_index(monkeypatch, fx.write_synthetic_index(tmp_path))

        result = _classify(_unindexed_file(tmp_path), title=fx.TITLE_QUERY_ABOVE_THRESHOLD, platform="ps1")

        assert (result.status, result.matched_platform, result.issues) == ("mismatch", "ps1", ())

    def test_tie_at_the_top_prefers_the_supplied_platform(self, tmp_path: Path, monkeypatch):
        fx.patch_classify_index(
            monkeypatch, _title_index(tmp_path, [("Same Game (USA)", "ps1"), ("Same Game (Europe)", "ps2")]),
        )

        result = _classify(_unindexed_file(tmp_path), title="Same Game", platform="ps2")

        assert (result.status, result.matched_platform, result.matched_title) == ("mismatch", "ps2", "Same Game (Europe)")
        assert result.issues == ()

    def test_exact_supplied_platform_match_survives_five_other_platform_variants(self, tmp_path: Path, monkeypatch):
        from formatscout.hashing.title_match import fuzzy_title_match
        regions = ("USA", "Europe", "Japan", "Korea", "Asia")
        index_path = _title_index(
            tmp_path, [(f"Same Game ({region})", "ps1") for region in regions] + [("Same Game (Brazil)", "ps2")],
        )
        fx.patch_classify_index(monkeypatch, index_path)
        # Premise: a single cross-platform top-5 is filled by the earlier ps1 ties.
        assert {m.platform for m in fuzzy_title_match("Same Game", index_path=index_path, limit=5)} == {"ps1"}

        result = _classify(_unindexed_file(tmp_path), title="Same Game", platform="ps2")

        assert (result.status, result.matched_platform, result.matched_title) == ("mismatch", "ps2", "Same Game (Brazil)")
        assert result.similarity == 1.0
        assert result.issues == ()

    def test_supplied_platform_match_above_threshold_wins_over_a_better_other_platform(self, tmp_path: Path, monkeypatch):
        # ratio("same game", "same gamer") == 18/19 ~ 0.947, above 0.80 but below ps1's 1.0.
        fx.patch_classify_index(
            monkeypatch, _title_index(tmp_path, [("Same Game (USA)", "ps1"), ("Same Gamer (USA)", "ps2")]),
        )

        result = _classify(_unindexed_file(tmp_path), title="Same Game", platform="ps2")

        assert (result.status, result.matched_platform, result.matched_title) == ("mismatch", "ps2", "Same Gamer (USA)")
        assert result.similarity is not None and 0.80 <= result.similarity < 1.0
        assert result.issues == ()

    def test_wrong_platform_only_when_supplied_platform_is_below_threshold(self, tmp_path: Path, monkeypatch):
        # ratio("same game", "same game collection") == 18/29 ~ 0.62, below 0.80.
        fx.patch_classify_index(
            monkeypatch, _title_index(tmp_path, [("Same Game (USA)", "ps1"), ("Same Game Collection (USA)", "ps2")]),
        )

        result = _classify(_unindexed_file(tmp_path), title="Same Game", platform="ps2")

        assert (result.status, result.matched_platform, result.matched_title) == ("mismatch", "ps1", "Same Game (USA)")
        assert [issue.code for issue in result.issues] == ["WRONG_PLATFORM"]

    def test_no_wrong_platform_when_no_platform_matches(self, tmp_path: Path, monkeypatch):
        fx.patch_classify_index(
            monkeypatch, _title_index(tmp_path, [("Other Thing (USA)", "ps1"), ("Same Game Collection (USA)", "ps2")]),
        )

        result = _classify(_unindexed_file(tmp_path), title="Same Game", platform="ps2")

        assert (result.status, result.matched_platform, result.issues) == ("not_in_index", None, ())

    def test_sequel_number_must_be_equal(self, tmp_path: Path, monkeypatch):
        # ratio("tekken 2", "tekken 3") == 0.875 would clear 0.80 without the numeric rule.
        fx.patch_classify_index(monkeypatch, _title_index(tmp_path, [("Tekken 2 (USA)", "ps1")]))

        result = _classify(_unindexed_file(tmp_path), title="Tekken 3", platform="ps1")

        assert result.status == "not_in_index"

    def test_roman_numeral_equals_digit(self, tmp_path: Path, monkeypatch):
        fx.patch_classify_index(monkeypatch, _title_index(tmp_path, [("Tekken III (USA)", "ps1")]))

        # ratio("tekken iii", "tekken 3") == 14/18 ~ 0.778, so a lower threshold.
        result = _classify(_unindexed_file(tmp_path), title="Tekken 3", platform="ps1", threshold=0.75)

        assert (result.status, result.matched_title) == ("mismatch", "Tekken III (USA)")

    def test_platform_none_still_skips_the_cross_platform_search(self, tmp_path: Path, monkeypatch):
        fx.patch_classify_index(monkeypatch, fx.write_synthetic_index(tmp_path))

        result = _classify(_unindexed_file(tmp_path), title=fx.TITLE_MATCH_INDEXED_TITLE, platform=None)

        assert result.status == "not_in_index"
