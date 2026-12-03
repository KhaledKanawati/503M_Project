from pathlib import Path

from flask import Blueprint, send_file

from .policy import guard

bp = Blueprint("web", __name__)
# Serve fixed filenames so request paths cannot select files from disk.
ASSETS = Path(__file__).with_name("assets")
SPEC = ASSETS.parent.parent / "openapi.json"


@bp.get("/")
@guard("browse")
def index():
    return send_file(ASSETS / "index.html", mimetype="text/html", conditional=False)


@bp.get("/assets/app.js")
@guard("assets")
def script():
    return send_file(ASSETS / "app.js", mimetype="text/javascript", conditional=False)


@bp.get("/assets/styles.css")
@guard("assets")
def stylesheet():
    return send_file(ASSETS / "styles.css", mimetype="text/css", conditional=False)


@bp.get("/openapi.json")
@guard("docs")
def openapi():
    return send_file(SPEC, mimetype="application/json", conditional=False)

