"""The restore page's upload lets every backup format through the file picker.

The picker had accept=".tar.gz,.tgz,.tar.zst,...". Browsers read a two-part
extension there by its last part, and one that does not know ".zst" greyed out
DirectAdmin's user.<creator>.<account>.tar.zst backups, so they could not be
chosen at all (36.50.27.63, 2026-11-30). The API checks the name instead and
says which formats it takes.
"""
from pathlib import Path

APP = (Path(__file__).resolve().parents[3] / "frontend" / "src" / "App.jsx").read_text(encoding="utf-8")


def test_the_restore_upload_has_no_accept_filter():
    # One line per tag here; a regex on [^>] would stop at the `=>` inside it.
    tags = [line for line in APP.splitlines()
            if '<input type="file"' in line and "uploadRestoreArchives(" in line]
    assert tags, "the restore upload input is gone"
    for tag in tags:
        assert "accept=" not in tag
