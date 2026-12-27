import logging
import struct
from pathlib import Path

from .constants import DIRECTORY_DEPTH2_SCAN_CAP_ENTRIES
from .exe_detect import _classify_pe_header
from .result import Candidate, Issue, IssueCode, Method, ScanResult, Status, null_scan_result, tier_for_confidence
from .utils.pointer_file import read_capped_lines
from .utils.safe_path import rejection_warning, resolve_pointer

logger = logging.getLogger(__name__)

_WINDOWS_MARKERS = frozenset({"WINDOWS", "WIN", "SYSTEM", "SYSTEM32", "PROGRAM FILES", "PROGRA~1"})
_DOS_TOOLS = frozenset({"DEICE.EXE", "PKUNZIP.EXE", "PKUNZIP.COM", "LZMA.EXE"})


def detect_directory(path: Path) -> ScanResult:
    """AUTORUN.INF tier first, then the marker-file/depth-2 heuristics.

    Warnings from a no-signal AUTORUN.INF result (e.g. a rejected OPEN=/RUN=
    pointer) are carried onto the heuristic result rather than dropped.
    """
    result = _detect_from_autorun(path)
    if result.platform is not None:
        return result
    fallback = _detect_from_directory(path)
    fallback.warnings.extend(result.warnings)
    fallback.issues += result.issues
    return fallback


def _detect_from_autorun(root: Path) -> ScanResult:
    _null = null_scan_result()
    try:
        autorun = None
        for name in ("AUTORUN.INF", "Autorun.inf", "autorun.inf"):
            candidate = root / name
            if candidate.is_file():
                autorun = candidate
                break
        if autorun is None:
            return _null
        exe_rel = _parse_autorun_exe(autorun)
        if exe_rel is None:
            return _null
        # The OPEN=/RUN= value is untrusted: resolve_pointer() rejects
        # "..", UNC, drive, device and ADS forms before any filesystem call,
        # and only its resolved path is opened. root_relative=True accepts
        # the common "\SETUP.EXE" form: one leading separator means the disc
        # root, which is the directory holding AUTORUN.INF (root here).
        resolution = resolve_pointer(root, exe_rel, root_relative=True)
        if resolution.status == "rejected":
            message = rejection_warning(exe_rel, resolution.reason or "rejected")
            _null.warnings.append(message)
            _null.issues += (Issue(IssueCode.POINTER_REJECTED, message),)
            return _null
        if resolution.path is None:
            return _null
        return _detect_from_pe(resolution.path)
    except Exception as exc:
        return ScanResult(
            title=None, platform_name=None, platform=None, confidence=0.0,
            reason=f"autorun detection error: {exc}",
            status=Status.ERROR, method=Method.NONE,
        )


def _parse_autorun_exe(autorun: Path) -> str | None:
    try:
        for line in read_capped_lines(autorun):
            stripped = line.strip()
            if stripped.upper().startswith(("OPEN=", "RUN=")):
                value = stripped.split("=", 1)[1].strip().strip('"')
                if value.lower().endswith(".exe"):
                    return value
        return None
    except (OSError, struct.error, UnicodeDecodeError) as exc:
        logger.debug("Failed to parse AUTORUN.INF at %s: %s", autorun, exc)
        return None


def _detect_from_pe(exe_path: Path) -> ScanResult:
    """Distinct from exe_detect.detect_exe(): this reports AUTORUN.INF-specific
    reason text and is reached from a directory scan rather than a bare .exe
    path, but the underlying PE-header classification is shared, see
    exe_detect._classify_pe_header().
    """
    try:
        with exe_path.open("rb") as fh:
            header = fh.read(4096)

        platform, confidence, branch, major_os = _classify_pe_header(header)

        if branch == "too_short_mz":
            return ScanResult(
                title=None, platform_name=None, platform=platform, confidence=confidence,
                reason="AUTORUN.INF points to MZ-only (DOS) executable",
                method=Method.PE_HEADER, authoritative=False, evidence=("autorun_exe", "mz_too_short_for_pe"),
            )
        if branch == "no_pe_signature":
            return ScanResult(
                title=None, platform_name=None, platform=platform, confidence=confidence,
                reason="AUTORUN.INF exe has MZ header but no PE signature, likely DOS",
                method=Method.PE_HEADER, authoritative=False, evidence=("autorun_exe", "mz_no_pe_signature"),
            )
        if branch == "platform_match":
            label = "(Windows NT 5+)" if platform == "winxp" else "(Windows 9x)"
            return ScanResult(
                title=None, platform_name=None, platform=platform, confidence=confidence,
                reason=f"PE MajorOperatingSystemVersion={major_os} {label}",
                method=Method.PE_HEADER, authoritative=False, evidence=("autorun_exe", "pe_major_os_version"),
            )
        return null_scan_result()
    except Exception as exc:
        return ScanResult(
            title=None, platform_name=None, platform=None, confidence=0.0,
            reason=f"PE parse error: {exc}",
            status=Status.ERROR, method=Method.NONE,
        )


def _detect_from_directory(root: Path) -> ScanResult:
    try:
        entries = {e.name.upper() for e in root.iterdir()}
    except OSError:
        return ScanResult(
            title=None, platform_name=None, platform=None, confidence=0.0,
            reason="cannot list directory",
            status=Status.ERROR, method=Method.NONE,
        )

    # Checked first, same as the PVD root-dir scan in iso_detect.py: an exact
    # marker filename is a stronger signal than the keyword/marker checks below.
    if "PS3_DISC.SFB" in entries:
        return ScanResult(
            title=None, platform_name=None, platform="ps3", confidence=0.9,
            reason="directory contains PS3_DISC.SFB, PS3 disc image",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_ps3_disc_sfb",),
        )
    if "XPSP" in entries or "I386" in entries:
        return ScanResult(
            title=None, platform_name=None, platform="winxp", confidence=0.6,
            reason="directory contains Windows XP installer structure (XPSP or I386)",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_winxp_installer",),
        )
    if "WIN98" in entries or ("AUTOEXEC.BAT" in entries and "SYSTEM.DAT" in entries):
        return ScanResult(
            title=None, platform_name=None, platform="win98", confidence=0.6,
            reason="directory contains Win98 marker files",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_win98_markers",),
        )
    if "WIN95" in entries or ("SETUP.EXE" in entries and "WIN.COM" in entries):
        return ScanResult(
            title=None, platform_name=None, platform="win95", confidence=0.6,
            reason="directory contains Win95 marker files",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_win95_markers",),
        )
    if "SYSTEM.CNF" in entries:
        cnf_path = next(
            (e for e in root.iterdir() if e.is_file() and e.name.upper() == "SYSTEM.CNF"),
            None,
        )
        # A SYSTEM.CNF that is unreadable, or readable but has no BOOT or
        # BOOT2 key (empty, garbage), names no platform (strict key rule, see
        # magic_detect.classify_system_cnf). Its presence still narrows the
        # answer to PS1 or PS2.
        unread_candidates = tuple(
            Candidate(ps, tier_for_confidence(0.4), ("dir_system_cnf_unreadable",)) for ps in ("ps1", "ps2")
        )
        if cnf_path is not None:
            from .magic.magic_detect import resolve_ps_generation_from_file
            platform = resolve_ps_generation_from_file(cnf_path)
            if platform not in ("ps1", "ps2"):
                return ScanResult(
                    title=None, platform_name=None, platform=None, confidence=0.4,
                    reason="directory contains SYSTEM.CNF but no BOOT or BOOT2 key could be read to confirm PS1 vs PS2",
                    warnings=["SYSTEM.CNF present but has no readable BOOT/BOOT2 key, select PS1 or PS2 manually"],
                    status=Status.AMBIGUOUS, method=Method.SYSTEM_CNF,
                    evidence=("dir_system_cnf_unreadable",), candidates=unread_candidates,
                )
            boot_key = "BOOT2" if platform == "ps2" else "BOOT"
            return ScanResult(
                title=None, platform_name=None, platform=platform, confidence=0.8,
                reason=f"directory SYSTEM.CNF {boot_key} key indicates {platform.upper()}",
                # Not authoritative: a loose SYSTEM.CNF in a folder is not tied
                # to a disc filesystem, any extracted tree or hand-made folder
                # can carry one. The key itself is matched strictly.
                method=Method.SYSTEM_CNF, authoritative=False, evidence=("dir_system_cnf",),
            )
        return ScanResult(
            title=None, platform_name=None, platform=None, confidence=0.4,
            reason="directory contains SYSTEM.CNF but file could not be read to confirm generation",
            warnings=["SYSTEM.CNF present but unreadable, select PS1 or PS2 manually"],
            status=Status.AMBIGUOUS, method=Method.SYSTEM_CNF,
            evidence=("dir_system_cnf_unreadable",), candidates=unread_candidates,
        )
    if "INSTALL.BAT" in entries or "INSTALL.COM" in entries:
        return ScanResult(
            title=None, platform_name=None, platform="dos", confidence=0.55,
            reason="directory contains INSTALL.BAT or INSTALL.COM at root",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_dos_install_script",),
        )

    depth2_names: set[str] = set(entries)
    try:
        for entry in root.iterdir():
            if len(depth2_names) >= DIRECTORY_DEPTH2_SCAN_CAP_ENTRIES:
                break
            if entry.is_dir():
                try:
                    for sub in entry.iterdir():
                        if len(depth2_names) >= DIRECTORY_DEPTH2_SCAN_CAP_ENTRIES:
                            break
                        depth2_names.add(sub.name.upper())
                except OSError:
                    pass
    except OSError:
        pass

    if _DOS_TOOLS.intersection(depth2_names):
        matched = next(iter(_DOS_TOOLS.intersection(depth2_names)))
        return ScanResult(
            title=None, platform_name=None, platform="dos", confidence=0.6,
            reason=f"directory contains DOS decompression tool {matched}",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_dos_tool",),
        )
    if any(n.endswith(".WAD") for n in depth2_names):
        return ScanResult(
            title=None, platform_name=None, platform="dos", confidence=0.55,
            reason="directory contains .WAD file (DOS game data)",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_wad_file",),
        )
    root_exts_all = {Path(e).suffix.lower() for e in entries}
    if root_exts_all.intersection({".1", ".2", ".3"}) and ".dat" in root_exts_all:
        return ScanResult(
            title=None, platform_name=None, platform="dos", confidence=0.55,
            reason="directory contains split archive files (.1/.2/.3) with .DAT, DOS installer",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_split_archive",),
        )
    if any(e.endswith(".BAT") for e in entries) and not entries.intersection(_WINDOWS_MARKERS):
        return ScanResult(
            title=None, platform_name=None, platform="dos", confidence=0.5,
            reason="directory contains .BAT file at root with no Windows indicators",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_root_bat",),
        )
    root_exts = {Path(e).suffix.lower() for e in entries if "." in e}
    dos_only = root_exts.issubset({".exe", ".com", ".bat", ".cfg", ".txt", ".ini", ""})
    if root_exts and dos_only and not entries.intersection(_WINDOWS_MARKERS):
        return ScanResult(
            title=None, platform_name=None, platform="dos", confidence=0.5,
            reason="directory contains only DOS executables with no Windows folders",
            method=Method.DIRECTORY_MARKER, authoritative=False, evidence=("dir_dos_only_extensions",),
        )

    return ScanResult(
        title=None, platform_name=None, platform=None, confidence=0.0,
        reason="no signal found",
        status=Status.NO_SIGNAL, method=Method.NONE,
    )
