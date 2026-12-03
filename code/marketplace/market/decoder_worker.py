"""One image per process. This file deliberately imports no marketplace code or keys."""
from io import BytesIO
import os
import sys
import warnings

if len(sys.argv) != 2:
    sys.exit(2)
# The parent supplies its read-only package directory, never an upload filename.
sys.path.insert(0, sys.argv[1])
from PIL import Image, ImageOps


def normalize(raw, mimetype):
    formats = {"image/jpeg": "JPEG", "image/png": "PNG"}
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        with Image.open(BytesIO(raw), formats=[formats[mimetype]]) as source:
            if source.width * source.height > 12_000_000 or max(source.size) > 6000:
                raise ValueError("dimensions")
            if getattr(source, "n_frames", 1) != 1:
                raise ValueError("animation")
            source.verify()
        with Image.open(BytesIO(raw), formats=[formats[mimetype]]) as source:
            source.load()
            image = ImageOps.exif_transpose(source).convert("RGBA")
            image.thumbnail((1600, 1600))
            # Rebuild pixels to discard metadata, trailing data and active payloads.
            clean = Image.new("RGB", image.size, "white")
            clean.paste(image, mask=image.getchannel("A"))
            result = BytesIO()
            clean.save(result, format="JPEG", quality=85)
            return result.getvalue()


def main():
    sys.stdout.buffer.write(b"READY\n")
    sys.stdout.buffer.flush()
    mimetype = sys.stdin.buffer.readline(32).decode("ascii").strip()
    raw = sys.stdin.buffer.read(5 * 1024 * 1024 + 1)
    try:
        if mimetype not in {"image/jpeg", "image/png"} or not 0 < len(raw) <= 5 * 1024 * 1024:
            raise ValueError("input")
        result = normalize(raw, mimetype)
    except Exception:
        # Return a fixed code, never hostile input or parser diagnostics.
        sys.exit(2)
    sys.stdout.buffer.write(result)
    sys.stdout.buffer.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
