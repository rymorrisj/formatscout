import heapq
import re
import threading
from collections.abc import Iterable
from difflib import SequenceMatcher
from pathlib import Path
from typing import NamedTuple

from ..index_path import resolve_index_path
from . import hash_lookup as _hash_lookup

# Redump/No-Intro titles carry region/language/revision tags in brackets
# ("(USA)", "(En,Fr,De,Es,It)", "(Disc 1)", "(Rev 1)") that a user-entered
# title almost never includes. Stripped before comparison so those tags don't
# drag the similarity ratio down for an otherwise-exact title.
_BRACKETED_RE = re.compile(r"[\(\[][^\)\]]*[\)\]]")

# A trailing disc number outside brackets ("Game - Disc 2", "game_disc1",
# "Game CD 2 of 3"), applied after _normalize_title() (lowercase). Bracketed
# "(Disc 1)" is already removed by _BRACKETED_RE.
_DISC_SUFFIX_RE = re.compile(r"(?:^|[\s_.\-]+)(?:disc|disk|cd)[\s_.\-#]*\d{1,2}(?:[\s_]*of[\s_]*\d{1,2})?[\s_.\-]*$")

# Numeric tokens: runs of letters (apostrophes kept inside, so "i'm" is not a
# numeral) and runs of ASCII digits, split apart so "x2" reads as X and 2.
_WORD_RE = re.compile(r"[^\W\d_]+(?:'[^\W\d_]+)*|[0-9]+")
# Canonical Roman numerals I..XXXIX (I, V, X only: L/C/D/M collide with real
# words such as "mix", "civ", "dc").
_ROMAN_RE = re.compile(r"x{0,3}(?:ix|iv|v?i{0,3})")
_ROMAN_VALUES = {"i": 1, "v": 5, "x": 10}

# Query cap (normalized characters) and the raw pre-cut applied before
# normalizing, so a huge input is never regex-scanned in full.
MAX_QUERY_CHARS = 256
_MAX_RAW_CHARS = 4 * MAX_QUERY_CHARS
# Index titles whose normalized form is longer than this are left out of the
# title table (no real game title comes close); bounds the per-pair cost.
_MAX_TITLE_CHARS = 512
DEFAULT_LIMIT = 5
_MAX_LIMIT = 50


class TitleMatch(NamedTuple):
    """One fuzzy_title_match() candidate: the index entry's platform, its original
    title, and the SequenceMatcher ratio of the normalized titles."""
    platform: str
    title: str
    score: float


class ExactTitleMatch(NamedTuple):
    """One exact_title_matches() hit: platform, original indexed title, and the
    entry's DAT system name (None when missing or not a string)."""
    platform: str
    title: str
    platform_name: str | None


class _Title(NamedTuple):
    normalized: str  # _normalize_title(original), what fuzzy matching compares
    original: str
    numbers: tuple[str, ...]  # _numeric_tokens(key)
    key: str  # normalized with a disc suffix removed, what exact matching compares
    platform_name: str | None


class _Signature(NamedTuple):
    """The stat identity of an index file: what the title cache is keyed on."""
    mtime_ns: int
    size: int


class _TitleCache(NamedTuple):
    path: Path
    signature: _Signature  # of the file the tables were built from
    platforms: tuple[str, ...]  # every platform in that index, in first-appearance order
    tables: dict[str, list[_Title]]  # {platform: titles}, only for platforms built so far


# The title tables of the one index used most recently, or None. Tables are
# built per platform, only for the platforms a call asks for (one pass over the index,
# which hash_lookup.load_index keeps in its own single-entry cache), and kept
# as one entry per platform. Memory bound: one index at a time; per platform, at most
# one _Title per distinct title (so at most one per index entry in total),
# each holding a title of at most 4 * _MAX_TITLE_CHARS characters and two
# normalized forms of at most _MAX_TITLE_CHARS. Only platforms present in the
# index get an entry, so caller-supplied platform names cannot grow the cache.
# Replaced (never mutated) once the new tables are complete, never evicted
# beforehand, so a failed load keeps the working tables; stored only when the
# index's mtime and size were the same before and after load_index().
# Guarded by _title_lock. clear_title_cache() drops it.
_title_cache: _TitleCache | None = None
_title_lock = threading.Lock()


def clear_title_cache(path: Path | None = None) -> None:
    """Drop the cached title tables: those of the index at *path*, or any
    when *path* is None. Safe for a path that was never loaded. Meant to be
    called by hash_lookup.forget_index() so forgetting an index also forgets
    its titles."""
    global _title_cache
    with _title_lock:
        if _title_cache is not None and (path is None or _title_cache.path == path):
            _title_cache = None


def _index_signature(index_path: Path) -> _Signature | None:
    """(mtime_ns, size) of *index_path*, or None when it cannot be stat'ed."""
    try:
        stat = index_path.stat()
    except OSError:
        return None
    return _Signature(stat.st_mtime_ns, stat.st_size)


def _normalize_title(title: str) -> str:
    stripped = _BRACKETED_RE.sub("", title)
    return " ".join(stripped.lower().split())


def _strip_disc_suffix(normalized: str) -> str:
    match = _DISC_SUFFIX_RE.search(normalized)
    if match is None or match.start() == 0:
        return normalized
    return normalized[:match.start()].rstrip(" _.-") or normalized


def _roman_value(token: str) -> int:
    total = 0
    prev = 0
    for ch in reversed(token):
        value = _ROMAN_VALUES[ch]
        if value < prev:
            total -= value
        else:
            total += value
            prev = value
    return total


def _numeric_tokens(text: str) -> tuple[str, ...]:
    """The numbers in *text*, in order, as canonical decimal strings: digit
    runs without leading zeros and Roman numerals I..XXXIX as their value
    ("vii" and "7" both give "7"). Never converts digit runs to int, so a long
    run cannot hit the int-from-str digit limit."""
    out: list[str] = []
    for word in _WORD_RE.findall(text):
        if word.isdigit() and word.isascii():
            out.append(word.lstrip("0") or "0")
        elif word.isascii() and _ROMAN_RE.fullmatch(word):
            out.append(str(_roman_value(word)))
    return tuple(out)


def _build_tables(
    index: dict, wanted: frozenset[str] | None,
) -> tuple[tuple[str, ...], dict[str, list[_Title]]]:
    """One pass over *index*: every platform it holds (first-appearance order) and
    {platform: [_Title, ...]} for the platforms in *wanted* (None: all). Each built platform
    present in the index gets an entry, an empty list when none of its titles
    is usable, so it is not rebuilt later."""
    all_platforms: dict[str, None] = {}
    tables: dict[str, list[_Title]] = {}
    seen: dict[str, set[str]] = {}
    for entry in index.values():
        entry_platform = entry.get("platform")
        if not isinstance(entry_platform, str):
            continue
        all_platforms[entry_platform] = None
        if wanted is not None and entry_platform not in wanted:
            continue
        platform_titles = tables.setdefault(entry_platform, [])
        original = entry.get("title")
        if not isinstance(original, str) or not original or len(original) > 4 * _MAX_TITLE_CHARS:
            continue
        platform_seen = seen.setdefault(entry_platform, set())
        if original in platform_seen:
            continue
        platform_seen.add(original)
        normalized = _normalize_title(original)
        if not normalized or len(normalized) > _MAX_TITLE_CHARS:
            continue
        key = _strip_disc_suffix(normalized)
        platform_name = entry.get("platform_name")
        platform_titles.append(_Title(
            normalized, original, _numeric_tokens(key), key, platform_name if isinstance(platform_name, str) else None,
        ))
    return tuple(all_platforms), tables


def _title_table(index_path: Path, platforms: Iterable[str] | None = None) -> dict[str, list[_Title]]:
    """{platform: [_Title, ...]} for the requested *platforms* (None: every platform in the
    index) that the index holds, in index first-appearance order. Only platforms
    not already cached are built (see _title_cache). A missing index
    (FileNotFoundError) is an empty table; other index failures propagate as
    IndexUnavailable."""
    global _title_cache
    before = _index_signature(index_path)
    try:
        index, _md5_index, _crc32_index = _hash_lookup.load_index(index_path)
    except FileNotFoundError:
        # No index present. Degrade to no candidates, the same
        # degrade-to-empty behavior classify() already applies when
        # load_index fails for the sha1/md5/crc32 tiers.
        return {}
    after = _index_signature(index_path)
    # Changed (or unreadable) across the load: the index in hand may not be
    # the file the signature describes, so use it without caching anything.
    signature = before if before is not None and before == after else None

    wanted = None if platforms is None else frozenset(platforms)
    if wanted is not None and not wanted:
        return {}

    with _title_lock:
        cached = _title_cache
        if signature is None or cached is None or cached.path != index_path or cached.signature != signature:
            cached = None

        if cached is None:
            all_platforms, tables = _build_tables(index, wanted)
            if signature is not None:
                _title_cache = _TitleCache(index_path, signature, all_platforms, tables)
        else:
            all_platforms = cached.platforms
            requested = all_platforms if wanted is None else [platform for platform in all_platforms if platform in wanted]
            missing = frozenset(platform for platform in requested if platform not in cached.tables)
            tables = cached.tables
            if missing:
                _all_platforms, built = _build_tables(index, missing)
                # A new dict, so a table already handed out is never mutated.
                tables = {**cached.tables, **built}
                _title_cache = cached._replace(tables=tables)

    return {platform: tables[platform] for platform in all_platforms if platform in tables and (wanted is None or platform in wanted)}


def fuzzy_title_match(
    title: str, *, index_path: Path | None = None, platforms: Iterable[str] | None = None,
    threshold: float = 0.80, limit: int = DEFAULT_LIMIT,
) -> list[TitleMatch]:
    """Approximate title match across every platform in the index (or only *platforms*).

    Returns up to *limit* (capped at 50) TitleMatch(platform, title, score)
    candidates whose score reaches *threshold*, best first (ties by platform, then
    title). Empty list (fail closed) when *title* is empty or normalizes to
    nothing, the index has no titles, or nothing clears *threshold*. Index
    entries without a string platform are never candidates.

    Matching: both sides are normalized (bracketed tags removed, lowercase,
    whitespace collapsed); the query is cut to MAX_QUERY_CHARS (256)
    normalized characters. A candidate must have the same numeric tokens as
    the query, in order (digit runs, and Roman numerals I..XXXIX normalized to
    their value, so "7" equals "VII" but "2" never equals "3"; a trailing
    disc number is ignored), then pass SequenceMatcher.real_quick_ratio() and
    quick_ratio() before the full ratio() is computed. Cost is one pass over
    the titles of the searched platforms with O(1)/O(len) prefilters per title;
    ratio() runs only for candidates whose upper bounds reach the current
    cut-off. Only the searched platforms' title tables are built and cached (see
    _title_cache), so platforms=[...] never builds the other platforms.

    index_path=None resolves like detect()'s index_path: FORMATSCOUT_INDEX_PATH,
    else the default cache (see index_path.py). A missing file at a custom
    path is an empty index; other index failures propagate as
    IndexUnavailable.
    """
    if not isinstance(title, str) or not title or limit < 1 or threshold != threshold:  # NaN fails closed
        return []
    limit = min(limit, _MAX_LIMIT)
    query = _normalize_title(title[:_MAX_RAW_CHARS])[:MAX_QUERY_CHARS]
    if not query:
        return []

    if index_path is None:
        index_path = resolve_index_path()
    table = _title_table(index_path, platforms)
    if not table:
        return []

    numbers = _numeric_tokens(_strip_disc_suffix(query))
    matcher = SequenceMatcher(None, "", query)
    # Min-heap of (score, arrival, TitleMatch); a new candidate replaces the
    # weakest only when strictly better, so ties keep the earlier entry.
    heap: list[tuple[float, int, TitleMatch]] = []
    arrival = 0
    for platform, titles in table.items():
        for entry in titles:
            if entry.numbers != numbers:
                continue
            floor = heap[0][0] if len(heap) >= limit else threshold
            matcher.set_seq1(entry.normalized)
            if matcher.real_quick_ratio() < floor or matcher.quick_ratio() < floor:
                continue
            score = matcher.ratio()
            if score <= 0.0 or score < floor:
                continue
            if len(heap) < limit:
                heapq.heappush(heap, (score, arrival, TitleMatch(platform, entry.original, score)))
            elif score > heap[0][0]:
                heapq.heapreplace(heap, (score, arrival, TitleMatch(platform, entry.original, score)))
            arrival += 1

    return sorted((item[2] for item in heap), key=lambda m: (-m.score, m.platform, m.title))


def exact_title_matches(
    title: str, platforms: Iterable[str], *, index_path: Path | None = None,
) -> list[ExactTitleMatch]:
    """Platforms among *platforms* whose index holds a title equal to *title* after
    normalization (bracketed tags removed, lowercase, whitespace collapsed, a
    trailing disc number removed). At most one ExactTitleMatch per platform (the
    first such title in index order), in the order of *platforms*.

    Fails closed (empty list) for an empty title, one longer than
    MAX_QUERY_CHARS after normalization (never truncated, so a cut cannot
    create a match), or an index with no titles. Cost is one equality scan
    over the titles of the requested platforms; only their title tables are built
    and cached (see _title_cache). index_path resolution and index
    failures are as in fuzzy_title_match().
    """
    if not isinstance(title, str) or not title or len(title) > _MAX_RAW_CHARS:
        return []
    key = _strip_disc_suffix(_normalize_title(title))
    if not key or len(key) > MAX_QUERY_CHARS:
        return []

    requested = tuple(dict.fromkeys(platforms))  # once: *platforms* may be a one-shot iterator
    if index_path is None:
        index_path = resolve_index_path()
    table = _title_table(index_path, requested)
    out: list[ExactTitleMatch] = []
    for platform in requested:
        for entry in table.get(platform, ()):
            if entry.key == key:
                out.append(ExactTitleMatch(platform, entry.original, entry.platform_name))
                break
    return out
