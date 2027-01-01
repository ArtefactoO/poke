import filecmp
import gzip
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def main():
    target, binary_path = sys.argv[1:]
    binary = Path(binary_path)
    binary_size = binary.stat().st_size
    name = f"poke-{target}.tar.gz"
    expected = f"poke {os.environ['GITHUB_REF_NAME'].removeprefix('v')}"

    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as work:
        archive = Path(work) / name
        extracted = Path(work) / "poke"
        with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as package:
            package.add(binary, arcname="poke", recursive=False)

        archive_size = archive.stat().st_size
        with gzip.open(archive, "rb") as stream, tarfile.open(fileobj=stream) as package:
            members = package.getmembers()
            if len(members) != 1:
                raise SystemExit(f"{name}: expected exactly one archive member")
            member = members[0]
            if member.name != "poke" or not member.isfile() or not member.mode & 0o100:
                raise SystemExit(f"{name}: expected one regular, executable poke")
            if not 0 < member.size == binary_size:
                raise SystemExit(f"{name}: invalid archived binary size {member.size}")
            with package.extractfile(member) as source, extracted.open("wb") as output:
                shutil.copyfileobj(source, output)
            if any(stream.read()):
                raise SystemExit(f"{name}: unexpected data after poke")

        if not filecmp.cmp(binary, extracted, shallow=False):
            raise SystemExit(f"{name}: archived binary differs from the build")
        extracted.chmod(0o755)
        actual = subprocess.check_output([extracted, "--version"], text=True).strip()
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected}, got {actual}")
        shutil.move(archive, name)

    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        print(f"- `{name}`: binary {binary_size} bytes, archive {archive_size} bytes ({actual})", file=summary)


if __name__ == "__main__":
    main()
