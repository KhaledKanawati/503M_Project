"""Check extracted submission integrity without starting services or installing packages."""
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
from zipfile import ZipFile


def verify(root):
    manifest = json.loads((root / "evidence" / "submission-manifest.json").read_text(encoding="utf-8"))
    for record in manifest["files"]:
        name = PurePosixPath(record["path"])
        if name.is_absolute() or ".." in name.parts or "\\" in str(name):
            raise ValueError("Unsafe manifest path")
        path = root.joinpath(*name.parts).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise ValueError("Missing submission file: " + str(name))
        raw = path.read_bytes()
        if len(raw) != record["bytes"] or hashlib.sha256(raw).hexdigest() != record["sha256"]:
            raise ValueError("Changed submission file: " + str(name))
        if path.suffix == ".py":
            ast.parse(raw.decode("utf-8-sig"), filename=str(name))
        if path.suffix == ".docx":
            with ZipFile(path) as document:
                if document.testzip() is not None:
                    raise ValueError("Corrupt Word document: " + str(name))
    spec = json.loads((root / "openapi.json").read_text(encoding="utf-8"))
    paths, operations = len(spec["paths"]), sum(len(ops) for ops in spec["paths"].values())
    if (paths, operations) != (37, 60):
        raise ValueError("Unexpected API inventory")
    print(f"Verified {len(manifest['files'])} file hashes, Python syntax, Word packages and {paths} API paths / {operations} operations.")
    print("This checks accidental changes against the supplied manifest, not authenticity or running-service security.")


if __name__ == "__main__":
    verify(Path(__file__).resolve().parent)
