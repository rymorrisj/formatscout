from pathlib import Path

from .hashing import hash_lookup as _hash_lookup
from .hashing.title_match import TitleMatch, fuzzy_title_match
from .index_errors import IndexUnavailable
from .index_path import coerce_index_path, resolve_index_path
from .result import ClassifyResult, HashKind, Issue, IssueCode
from .utils.text import one_line
from .validators.chd_validator import (
    detect_chd_platform,
    extract_embedded_sha1,
    unsupported_version,
)

__all__ = ["classify"]

# Override hook for the index path (None: explicit argument, then
# FORMATSCOUT_INDEX_PATH, then the default cache; see index_path.py). The test
# suite points it at a tmp path; leave it None in application code.
_INDEX_PATH: Path | None = None
_DEFAULT_THRESHOLD = 0.80
# How many title candidates classify() asks for per search (the supplied platform
# is searched separately, so this never limits whether its match is found).
_TITLE_CANDIDATES = 5


def classify(
    path: Path, title: str, platform: str | None, *, threshold: float = _DEFAULT_THRESHOLD,
    index_path: "Path | str | None" = None, strict: bool = False,
) -> ClassifyResult:
    """Five-state verification classification, see ClassifyResult for what
    each status means. Establishes a classification from scratch (ingest, or
    a from-scratch re-check), unlike verify(), which compares against an
    already-known expected_sha1.

    index_path: keyword-only, the hash index to use instead of the
    FORMATSCOUT_INDEX_PATH / default-cache resolution (see index_path.py).

    status="unchecked" covers three cases, told apart by the issue code: an
    OSError while hashing the file (HASH_FAILED), a CHD whose header hash cannot
    be compared (CHD_VERSION_UNSUPPORTED, CHD_NOT_COMPARABLE or
    CHD_RAWSHA1_MISSING), and an index that cannot be
    obtained or used (INDEX_UNAVAILABLE: offline mode, backoff, a failed
    download, an oversized or corrupt index; computed_sha1 is still set).
    A missing index file at a custom path is the same case, with the code
    INDEX_MISSING. With strict=True the last case raises IndexUnavailable instead.

    Title fallback (no hash matched): the best title match inside *platform* is
    computed on its own (fuzzy_title_match(platforms=[platform])), separately from the
    cross-platform search, so other-platform candidates can never push it out. When
    *platform* has a match at or above *threshold*, the result is "mismatch" with
    that title and matched_platform=platform, even if another platform scores the same or
    higher (ties and near-ties favour the supplied platform). Only when *platform* has
    no such match is every other platform searched; if one matches, the status is
    still "mismatch" but matched_title/similarity describe that out-of-platform
    title, matched_platform is its platform, and a WRONG_PLATFORM issue is added.
    platform=None (or empty) still skips the title fallback entirely (fail closed).
    Numeric tokens must agree for any title match (see fuzzy_title_match()),
    so sequels that differ only by a number no longer produce "mismatch".
    """
    explicit_index = coerce_index_path(index_path)
    try:
        hashes = _hash_lookup.hash_file(path)
    except OSError as exc:
        return ClassifyResult(
            status="unchecked", computed_sha1=None, matched_title=None, similarity=None,
            reason=f"could not hash file: {exc}",
            issues=(Issue(IssueCode.HASH_FAILED, f"could not hash file: {exc}"),),
        )

    computed_sha1 = hashes.sha1
    issues: list[Issue] = []

    try:
        resolved_index = resolve_index_path(explicit_index, override=_INDEX_PATH)
        index, md5_index, crc32_index = _hash_lookup.load_index(resolved_index)
    except IndexUnavailable as exc:
        if strict:
            raise
        return _index_unchecked(path, computed_sha1, exc)
    except FileNotFoundError as exc:  # no file at a custom path
        if strict:
            raise IndexUnavailable(str(exc)) from exc
        return _index_unchecked(path, computed_sha1, exc)

    # CHD containers never match on raw file bytes, chdman compresses and
    # wraps the original track data, so the raw md5/crc32 tiers are also
    # meaningless for them (same reasoning as hash_lookup.lookup()). The
    # embedded rawsha1 is used for the verified-tier lookup only,
    # computed_sha1 above (the file's own real hash) is still what gets
    # persisted and returned, since that is what identifies this exact file
    # for a future re-check.
    is_chd = path.suffix.lower() == ".chd"
    lookup_sha1 = computed_sha1
    sha1_kind: HashKind = "sha1"
    container = detect_chd_platform(path).container if is_chd else None
    if container in ("chd_cd", "chd_gd"):
        # The header hash covers 2448 byte frames and padding, so it can never
        # equal the per track hashes in the index. No hit and no miss means
        # anything, and a title match must not turn into a mismatch.
        return _chd_unchecked(
            computed_sha1, issues, IssueCode.CHD_NOT_COMPARABLE,
            "the header hash of a CD or GD-ROM CHD cannot be compared with per track index hashes",
        )
    if is_chd:
        embedded = extract_embedded_sha1(path)
        if embedded is not None:
            lookup_sha1 = embedded
            sha1_kind = "chd_rawsha1"
        else:
            version = unsupported_version(path)
            if version is not None:
                return _chd_unchecked(
                    computed_sha1, issues, IssueCode.CHD_VERSION_UNSUPPORTED,
                    f"CHD header version {version} is not supported, only version 5 is read",
                )
            issues.append(Issue(
                IssueCode.CHD_RAWSHA1_MISSING, "no usable embedded rawsha1 in the CHD header, raw file sha1 looked up instead",
            ))

    if lookup_sha1 in index:
        if sha1_kind == "chd_rawsha1":
            # The header rawsha1 is a forgeable claim, never checked against
            # the hunks, so it cannot read as a verification.
            issues.append(Issue(
                IssueCode.CLAIM_UNVERIFIED,
                "the CHD header rawsha1 matched an index entry but was not checked against the image data",
            ))
            return ClassifyResult(
                status="caution", computed_sha1=computed_sha1, matched_title=None, similarity=None,
                reason=f"CHD header rawsha1 claim matches an index entry (unverified): {lookup_sha1}",
                matched_platform=_entry_platform(index[lookup_sha1]), hash_kind=sha1_kind, issues=tuple(issues),
            )
        conflict = _hash_lookup.size_conflict(index[lookup_sha1], path)
        if conflict is not None:
            indexed_title = index[lookup_sha1].get("title")
            return ClassifyResult(
                status="mismatch", computed_sha1=computed_sha1,
                matched_title=indexed_title if isinstance(indexed_title, str) else None, similarity=None,
                reason=conflict, matched_platform=_entry_platform(index[lookup_sha1]), hash_kind=sha1_kind,
                issues=(*issues, Issue(IssueCode.SIZE_MISMATCH, conflict)),
            )
        return ClassifyResult(
            status="verified", computed_sha1=computed_sha1, matched_title=None, similarity=None,
            reason=f"sha1 match: {lookup_sha1}",
            matched_platform=_entry_platform(index[lookup_sha1]), hash_kind=sha1_kind, issues=tuple(issues),
        )

    if is_chd and sha1_kind == "sha1":
        return _chd_unchecked(computed_sha1, issues, None, "the CHD has no usable embedded rawsha1 to compare")
    if is_chd and container != "chd_dvd":
        return _chd_unchecked(
            computed_sha1, issues, IssueCode.CHD_NOT_COMPARABLE,
            "the CHD has no recognised media tag, so its header hash may not be comparable with the index",
        )

    # A weak hit counts only when the entry's recorded size equals the file's
    # and its platform is the supplied one. Entries without a size never count.
    if not is_chd and platform:
        entry = _hash_lookup.weak_entry(md5_index, hashes.md5, path)
        if entry is not None and _entry_platform(entry) == platform:
            return ClassifyResult(
                status="caution", computed_sha1=computed_sha1, matched_title=None, similarity=None,
                reason=f"md5 match, no sha1 match: {hashes.md5}",
                matched_platform=platform, hash_kind="md5", issues=tuple(issues),
            )
        entry = _hash_lookup.weak_entry(crc32_index, hashes.crc32, path)
        if entry is not None and _entry_platform(entry) == platform:
            return ClassifyResult(
                status="caution", computed_sha1=computed_sha1, matched_title=None, similarity=None,
                reason=f"crc32 match, no sha1 match: {hashes.crc32}",
                matched_platform=platform, hash_kind="crc32", issues=tuple(issues),
            )

    match: TitleMatch | None = None
    if platform:
        try:
            # The supplied platform is searched on its own, so candidates from
            # other platforms can never crowd an in-platform match out of a top-k.
            in_platform = fuzzy_title_match(
                title, index_path=resolved_index, platforms=(platform,), threshold=threshold, limit=_TITLE_CANDIDATES,
            )
            other = [] if in_platform else fuzzy_title_match(
                title, index_path=resolved_index, threshold=threshold, limit=_TITLE_CANDIDATES,
            )
        except IndexUnavailable as exc:
            if strict:
                raise
            return _index_unchecked(path, computed_sha1, exc)
        match = in_platform[0] if in_platform else _best_other_platform_match(other, platform)
    if match is not None and match.platform == platform:
        return ClassifyResult(
            status="mismatch", computed_sha1=computed_sha1, matched_title=match.title, similarity=match.score,
            reason=(
                f"title '{title}' is a {match.score:.0%} match for indexed title "
                f"'{match.title}', but no hash from this file matches any entry for it"
            ),
            matched_platform=platform, issues=tuple(issues),
        )
    if match is not None:
        wrong_platform = one_line(
            f"best title match '{match.title}' is in platform '{match.platform}', not the supplied '{platform}'", limit=200,
        )
        issues.append(Issue(IssueCode.WRONG_PLATFORM, wrong_platform))
        return ClassifyResult(
            status="mismatch", computed_sha1=computed_sha1, matched_title=match.title, similarity=match.score,
            reason=(
                f"title '{title}' is a {match.score:.0%} match for indexed title "
                f"'{match.title}' in platform '{match.platform}', outside the supplied platform '{platform}', "
                "and no hash from this file matches any entry"
            ),
            matched_platform=match.platform, issues=tuple(issues),
        )

    return ClassifyResult(
        status="not_in_index", computed_sha1=computed_sha1, matched_title=None, similarity=None,
        reason="no sha1 match, no size-checked md5/crc32 match and no confident title match in hash_index.json",
        issues=tuple(issues),
    )


def _chd_unchecked(
    computed_sha1: str, issues: list[Issue], code: IssueCode | None, message: str,
) -> ClassifyResult:
    """The "unchecked" result for a CHD with nothing valid to compare."""
    added = () if code is None else (Issue(code, message),)
    return ClassifyResult(
        status="unchecked", computed_sha1=computed_sha1, matched_title=None, similarity=None,
        reason=message, issues=(*issues, *added),
    )


def _index_issue_code(exc: OSError) -> IssueCode:
    return IssueCode.INDEX_MISSING if isinstance(exc, FileNotFoundError) else IssueCode.INDEX_UNAVAILABLE


def _index_unchecked(path: Path, computed_sha1: str, exc: OSError) -> ClassifyResult:
    """The "unchecked" result for an unusable index: the file hashed fine, so
    computed_sha1 is kept. Logged once per backoff window like detect()."""
    reason = f"hash index unavailable: {one_line(str(exc), limit=300)}"
    _hash_lookup._report_index_failure(f"{reason} (while classifying {str(path)!r})")
    return ClassifyResult(
        status="unchecked", computed_sha1=computed_sha1, matched_title=None, similarity=None,
        reason=reason, issues=(Issue(_index_issue_code(exc), reason),),
    )


def _best_other_platform_match(matches: list[TitleMatch], platform: str) -> TitleMatch | None:
    """The best of *matches* (sorted best first) outside *platform*, or None. Only
    consulted once *platform* itself has no match at or above the threshold; the
    filter guards against the index changing between the two searches."""
    return next((candidate for candidate in matches if candidate.platform != platform), None)


def _entry_platform(entry: object) -> str | None:
    """The platform of a matched index entry, or None when it is missing or not a
    string (index files can be user-built, so values are not trusted)."""
    platform = entry.get("platform") if isinstance(entry, dict) else None
    return platform if isinstance(platform, str) else None
