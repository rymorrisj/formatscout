import logging
import struct
from pathlib import Path

from ..magic.magic_detect import detect_from_magic, magic_tags
from ..result import Candidate, Method, ScanResult, Status, tier_for_confidence
from ..utils.pointer_file import read_capped_lines

logger = logging.getLogger(__name__)


def resolve_bin_cue(
    bin_path: Path, dir_cache: dict[Path, list[Path]] | None = None,
) -> ScanResult:
    """
    Resolve platform for a .bin file using its sibling .cue sheet.

    Pipeline:
      1. Locate a .cue in the same directory whose stem matches the .bin's
         stem (case-insensitive). The .cue's FILE line is not consulted, so a
         .cue that references a differently named .bin is not found.
      2. If found: parse first TRACK type, then re-run magic on .bin. A magic
         hit returns 0.85 with the track type as secondary signal. Both
         production callers already ran magic on this .bin and only reach
         here when it returned no platform, so in the normal pipeline the re-run
         finds nothing and the track type decides the result. The 0.85 branch
         is reached only when this function is called directly.
      3. If no .cue: return low-confidence result with actionable warning.

    Status tags: a magic hit is tagged as magic_tags() says; MODE2/2352 is
    "ambiguous" (PS1/PS2/Dreamcast candidates); MODE1/2352, AUDIO and other
    track types are "container_only" (container "bin_cue"); no cue, or a cue
    with no parseable TRACK, is "no_signal".

    dir_cache: caller-owned {parent_dir: entries} map so repeated calls in one
    directory share a single iterdir(). Scope it to one scan sequence, never a
    long-lived cache, or it will serve a stale directory listing.
    """
    cue_path = _find_cue(bin_path, dir_cache)

    if cue_path is None:
        return ScanResult(
            title=None,
            platform_name=None,
            platform=None,
            confidence=0.3,
            reason=f"{bin_path.name}: no sibling .cue sheet found",
            warnings=[
                f"{bin_path.name}: .bin files cannot be reliably identified without their "
                "cue sheet, add the matching .cue file for accurate detection"
            ],
            status=Status.NO_SIGNAL,
            method=Method.NONE,
        )

    track_type = _parse_cue_track_type(cue_path)

    # Repeats work: both current callers (detector._detect_file and
    # iso_detect.detect_cue) already ran detect_from_magic on this .bin and only
    # reach here after it returned no platform.
    platform, reason = detect_from_magic(bin_path, "bin")
    if platform is not None:
        method, authoritative = magic_tags(reason)
        return ScanResult(
            title=None,
            platform_name=None,
            platform=platform,
            confidence=0.85,
            reason=f"{reason} (confirmed by {cue_path.name})",
            method=method,
            authoritative=authoritative,
            container="bin_cue",
        )

    if track_type == "MODE2/2352":
        return ScanResult(
            title=None,
            platform_name=None,
            platform=None,
            confidence=0.4,
            reason=(
                f"{cue_path.name} declares MODE2/2352, raw CD-ROM image, "
                "platform ambiguous (PS1 / PS2 / Dreamcast)"
            ),
            warnings=[
                "no magic byte match in first sector; add this title to the hash index "
                "for definitive platform identification"
            ],
            status=Status.AMBIGUOUS,
            method=Method.STRUCTURAL,
            container="bin_cue",
            evidence=("cue_track_mode2_2352",),
            candidates=tuple(
                Candidate(candidate, tier_for_confidence(0.4), ("cue_track_mode2_2352",))
                for candidate in ("ps1", "ps2", "dreamcast")
            ),
        )

    if track_type == "MODE1/2352":
        return ScanResult(
            title=None,
            platform_name=None,
            platform=None,
            confidence=0.35,
            reason=f"{cue_path.name} declares MODE1/2352, generic CD-ROM data disc, platform undetermined",
            warnings=["no platform-specific signals found in MODE1 sector"],
            status=Status.CONTAINER_ONLY,
            method=Method.STRUCTURAL,
            container="bin_cue",
            evidence=("cue_track_mode1_2352",),
        )

    if track_type == "AUDIO":
        return ScanResult(
            title=None,
            platform_name=None,
            platform=None,
            confidence=0.2,
            reason=f"{cue_path.name} first TRACK is AUDIO, no data track to inspect",
            warnings=["cue sheet describes an audio disc or multi-track image with audio first"],
            status=Status.CONTAINER_ONLY,
            method=Method.STRUCTURAL,
            container="bin_cue",
            evidence=("cue_track_audio",),
        )

    if track_type is not None:
        return ScanResult(
            title=None,
            platform_name=None,
            platform=None,
            confidence=0.25,
            reason=f"{cue_path.name}: unrecognised track type '{track_type}'",
            warnings=["cannot infer platform from this track type"],
            status=Status.CONTAINER_ONLY,
            method=Method.STRUCTURAL,
            container="bin_cue",
            evidence=("cue_track_other",),
        )

    return ScanResult(
        title=None,
        platform_name=None,
        platform=None,
        confidence=0.2,
        reason=f"{cue_path.name}: cue sheet contains no parseable TRACK declaration",
        warnings=["malformed or empty cue sheet"],
        status=Status.NO_SIGNAL,
        method=Method.NONE,
    )


def _find_cue(bin_path: Path, dir_cache: dict[Path, list[Path]] | None = None) -> Path | None:
    """Case-insensitive search for a .cue file with the same stem in the same directory.

    When dir_cache is supplied, the parent directory's listing is read once
    (iterdir()) and reused for every .bin file sharing that directory, instead
    of rescanning the directory on every call.
    """
    parent = bin_path.parent
    if dir_cache is not None:
        entries = dir_cache.get(parent)
        if entries is None:
            try:
                entries = list(parent.iterdir())
            except OSError:
                entries = []
            dir_cache[parent] = entries
    else:
        try:
            entries = list(parent.iterdir())
        except OSError:
            entries = []

    target_stem = bin_path.stem.lower()
    for candidate in entries:
        if candidate.suffix.lower() == ".cue" and candidate.stem.lower() == target_stem:
            return candidate
    return None


def _parse_cue_track_type(cue_path: Path) -> str | None:
    """
    Return the type of the first TRACK line in the cue sheet.

    Standard values: MODE1/2352, MODE2/2352, MODE1/2048, AUDIO.
    Returns None if the cue sheet is unreadable or contains no TRACK line.
    """
    try:
        for line in read_capped_lines(cue_path):
            stripped = line.strip().upper()
            if stripped.startswith("TRACK "):
                parts = stripped.split()
                if len(parts) >= 3:
                    return parts[2]
        return None
    except (OSError, struct.error, UnicodeDecodeError) as exc:
        logger.debug("Failed to parse cue sheet %s: %s", cue_path, exc)
        return None
