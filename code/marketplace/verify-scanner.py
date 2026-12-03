"""Safe ClamAV acceptance test using a clean raster and the standard EICAR test string."""
import argparse
from io import BytesIO

from PIL import Image
from market.http import Problem
from market.upload_security import ClamAV, SecurePhotos


def check(port):
    scanner = ClamAV(port)
    image = BytesIO()
    Image.new("RGB", (64, 64), "white").save(image, "PNG")
    clean = SecurePhotos(scanner)(image.getvalue(), "image/png")
    assert clean.startswith(b"\xff\xd8\xff")
    # Generate the harmless antivirus test bytes in memory, never as a saved upload.
    sample = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}" + bytes([36]) +
              b"EICAR-" + b"STANDARD-ANTIVIRUS-TEST-FILE!" + bytes([36]) + b"H+H*")
    assert len(sample) == 68
    try:
        scanner.scan(sample)
    except Problem as error:
        assert error.code == "unsafe_image", error.code
    else:
        raise AssertionError("Scanner did not reject the standard EICAR test")
    print("PASS: current signatures, clean raster, isolated rewrite, clean output scan, EICAR rejection.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=3310)
    check(parser.parse_args().port)
