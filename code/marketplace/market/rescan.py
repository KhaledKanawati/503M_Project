"""Periodic stored-image scanning with bounded batches and replacement-safe withdrawal."""
import threading

from .db import get_db, transaction
from .http import audit


class Rescanner:
    def __init__(self, app, scanner):
        self.app, self.scanner = app, scanner
        self.stop = threading.Event()

    def once(self):
        checked = withdrawn = 0
        after = ""
        with self.app.app_context():
            from .audit_outbox import deliver
            deliver()
            db = get_db()
            while True:
                rows = db.execute("SELECT product_id,data FROM product_photos WHERE product_id>? ORDER BY product_id LIMIT 10", (after,)).fetchall()
                if not rows:
                    break
                for row in rows:
                    raw = bytes(row["data"])
                    try:
                        self.scanner.scan(raw)
                    except Exception as error:
                        if getattr(error, "code", None) != "unsafe_image":
                            audit("photo_rescan", outcome="deny", reason="scanner_unavailable")
                            raise
                        with transaction(db, write=True):
                            # A newer replacement must not be removed by an older scan result.
                            result = db.execute("DELETE FROM product_photos WHERE product_id=? AND data=?", (row["product_id"], raw))
                            if result.rowcount:
                                db.execute("UPDATE products SET status='Draft' WHERE id=?", (row["product_id"],))
                                withdrawn += 1
                                audit("photo_rescan", product_id=row["product_id"], outcome="deny", reason="malware")
                    checked += 1
                    after = row["product_id"]
            audit("photo_rescan", outcome="allow", reason="completed")
        return checked, withdrawn

    def start(self):
        def loop():
            while not self.stop.is_set():
                try:
                    self.once()
                    delay = 12 * 3600
                except Exception:
                    delay = 300
                self.stop.wait(delay)
        thread = threading.Thread(target=loop, name="stored-photo-rescan", daemon=True)
        thread.start()
        return thread
