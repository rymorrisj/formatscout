"""Check the built sdist and wheel: python .github/check_dists.py [dist directory]"""

import re
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

# Must equal the package-data globs in pyproject.toml.
DATA = {"formatscout/py.typed", "formatscout/magic/magic_signatures.toml"}

errors = []


def check(ok, message):
    if not ok:
        errors.append(message)


dist = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
with open("pyproject.toml", "rb") as f:
    config = tomllib.load(f)
version = config["project"]["version"]

declared = set()
for package, globs in config["tool"]["setuptools"]["package-data"].items():
    root = Path(package.replace(".", "/"))
    for glob in globs:
        found = {p.as_posix() for p in root.glob(glob)}
        check(found, f"package-data glob {package}: {glob} matches nothing")
        declared |= found
check(declared == DATA, f"package-data and this check disagree on {sorted(declared ^ DATA)}")

[wheel] = dist.glob("*.whl")
[sdist] = dist.glob("*.tar.gz")
check(wheel.name == f"formatscout-{version}-py3-none-any.whl", f"wheel: unexpected name {wheel.name}")
check(sdist.name == f"formatscout-{version}.tar.gz", f"sdist: unexpected name {sdist.name}")

with zipfile.ZipFile(wheel) as zf:
    names = set(zf.namelist())
    info = f"formatscout-{version}.dist-info"
    fields = zf.read(f"{info}/WHEEL").decode().splitlines()
    init = zf.read("formatscout/__init__.py").decode()
print(wheel.name, *sorted(names), sep="\n  ")
tags = [line for line in fields if line.startswith("Tag:")]
check(tags == ["Tag: py3-none-any"], f"wheel: wrong metadata tags {tags}")
missing = (DATA | {f"{info}/licenses/LICENSE"}) - names
check(not missing, f"wheel: missing {sorted(missing)}")
check(re.search(rf'^__version__ = "{re.escape(version)}"$', init, re.MULTILINE), "wheel: __version__ differs from pyproject")

with tarfile.open(sdist) as tf:
    sdist_names = {m.name.partition("/")[2] for m in tf.getmembers() if m.isfile()}
print(sdist.name, *sorted(sdist_names), sep="\n  ")
missing = (DATA | {"LICENSE", "pyproject.toml"}) - sdist_names
check(not missing, f"sdist: missing {sorted(missing)}")

for label, members in (("wheel", names), ("sdist", sdist_names)):
    extra = {n for n in members if n.endswith("hash_index.json") or n.startswith("formatscout/tests/")}
    check(not extra, f"{label}: contains {sorted(extra)}")

for message in errors:
    print(f"::error::{message}")
sys.exit(bool(errors))
