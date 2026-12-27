import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.parsers import expat

from ..constants import DAT_FILE_READ_CAP_BYTES

logger = logging.getLogger(__name__)

# Redump/No-Intro DAT <header><name> platform strings, checked in order
# (most-specific first):
# - "PlayStation 3" before "PlayStation 2" before the bare "PlayStation"
#   substring.
# - "Xbox 360" before the bare "Xbox" substring.
# - "Super Nintendo Entertainment System" before the "Nintendo
#   Entertainment System" substring it contains.
#
# The bare "playstation" and "xbox" markers are still substring matches.
# A future platform string containing one of them ("PlayStation 4/5",
# "PlayStation Portable/Vita", "Xbox One/Series") with no more-specific
# marker ahead of it in this list will silently fall into ps1/xbox, the
# same way PS3 and Xbox 360 did before this fix. None of those platforms
# are in this package's platform vocabulary yet. Do not add a marker for one
# without deciding on its platform value first.
#
# Confirmed against real Redump DAT header text in hash_index.json:
# "Sony - PlayStation", "Sony - PlayStation 2", "Sony - PlayStation 3",
# "Microsoft - Xbox", "Microsoft - Xbox 360", presumably "Sega -
# Dreamcast" following the same pattern.
#
# The NES/SNES/N64 entries follow No-Intro's "<Manufacturer> - <full
# system name>" convention but are unverified against a real No-Intro DAT.
_PLATFORM_MARKERS: list[tuple[str, str]] = [
    ("playstation 3", "ps3"),
    ("playstation 2", "ps2"),
    ("playstation", "ps1"),
    ("xbox 360", "xbox360"),
    ("xbox", "xbox"),
    ("dreamcast", "dreamcast"),
    ("super nintendo entertainment system", "snes"),
    ("nintendo entertainment system", "nes"),
    ("nintendo 64", "n64"),
]

# Deliberately no "ibm pc compatible" entry.
# - Redump's single PC disc category covers DOS and Windows 95/98/XP
#   together. The header name alone cannot separate those platforms.
# - Any blanket mapping, "dos" included, would let a confidence=1.0 hash
#   match silently mislabel a Windows title.
# - Falling through to platform=None is the safe default until a per-title
#   strategy exists (inspecting individual game entries, not the shared
#   header name).
# Do not reintroduce a blanket mapping for this platform.


def _resolve_platform(platform_name: str | None) -> str | None:
    if not platform_name:
        return None
    lowered = platform_name.lower()
    for marker, platform in _PLATFORM_MARKERS:
        if marker in lowered:
            return platform
    return None


class _PrologDone(Exception):
    """Stops the pre-parse at the root element."""


def _reject_internal_dtd(raw: bytes, path: Path) -> None:
    """Refuse a DAT whose DOCTYPE has an internal subset, the only place an
    entity can be declared: ElementTree expands those and never fetches an
    external DTD. The plain external DOCTYPE of real Logiqx, Redump and
    No-Intro files is accepted.

    expat reads the prolog itself, so the encoding and quoting of the file
    cannot hide a declaration. Reading stops at the root element.
    """
    def on_doctype(_name, _system_id, _public_id, has_internal_subset):
        if has_internal_subset:
            raise ValueError(
                f"Failed to parse DAT file {path}: refusing a document whose DOCTYPE has an "
                "internal subset (entity expansion risk)"
            )

    def on_element(_name, _attrs):
        raise _PrologDone

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = on_doctype
    parser.StartElementHandler = on_element
    try:
        parser.Parse(raw, True)
    except (_PrologDone, expat.ExpatError):
        pass  # malformed XML is reported by ET.fromstring()


def parse_dat(path: Path) -> list[dict]:
    source = path.stem
    records: list[dict] = []

    size = path.stat().st_size
    if size > DAT_FILE_READ_CAP_BYTES:
        raise ValueError(
            f"Failed to parse DAT file {path}: file is {size} bytes, exceeding the "
            f"{DAT_FILE_READ_CAP_BYTES}-byte cap for DAT files"
        )

    raw = path.read_bytes()
    _reject_internal_dtd(raw, path)

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Failed to parse DAT file {path}: {exc}") from exc

    # Platform hint lives in <header><name> on TOSEC and some Redump DATs only.
    platform_name: str | None = None
    header = root.find("header")
    if header is not None:
        name_el = header.find("name")
        if name_el is not None and name_el.text:
            platform_name = name_el.text.strip()

    for game in root.iter("game"):
        game_name = game.get("name")
        if not game_name:
            logger.warning("Skipping <game> with no name attribute in %s", path.name)
            continue

        for rom in game.iter("rom"):
            sha1 = (rom.get("sha1") or "").lower().strip()
            md5 = (rom.get("md5") or "").lower().strip()
            # Logiqx/Redump/TOSEC spell the attribute "crc"; "crc32" is a
            # tolerated variant seen in some hand-rolled DATs.
            crc32 = (rom.get("crc") or rom.get("crc32") or "").lower().strip()

            if not sha1 and not md5 and not crc32:
                logger.warning(
                    "Skipping rom '%s' in game '%s' (%s): no hash fields",
                    rom.get("name", ""),
                    game_name,
                    path.name,
                )
                continue

            record: dict = {
                "title": game_name,
                "platform_name": platform_name,
                "platform": _resolve_platform(platform_name),
                "source": source,
            }
            size = rom.get("size") or ""
            if size.isascii() and size.isdigit() and len(size) <= 18:
                record["size"] = int(size)
            if sha1:
                record["sha1"] = sha1
            if md5:
                record["md5"] = md5
            if crc32:
                record["crc32"] = crc32

            records.append(record)

    return records
