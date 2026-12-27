from .classify import classify
from .detector import detect
from .hashing.hash_lookup import hash_file
from .index import IndexIntegrityError, IndexUnavailable, ensure_index
from .result import (
    Candidate,
    ClassifyResult,
    HashFileResult,
    HashKind,
    Issue,
    IssueCode,
    Method,
    Platform,
    ScanResult,
    Status,
    Tier,
    VerifyResult,
    tier_for_confidence,
)
from .validators.chd_validator import extract_embedded_sha1
from .verify import verify

# Kept in sync by hand with [project].version in pyproject.toml. The dist check
# in .github/check_dists.py fails when they differ.
__version__ = "0.3.0"

__all__ = [
    "detect", "ScanResult", "verify", "VerifyResult", "classify", "ClassifyResult",
    "hash_file", "HashFileResult", "extract_embedded_sha1", "Platform",
    "Status", "Method", "Tier", "Candidate", "Issue", "IssueCode", "HashKind", "tier_for_confidence",
    "ensure_index", "IndexUnavailable", "IndexIntegrityError",
]
