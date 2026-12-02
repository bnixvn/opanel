"""The sign-in form does not fill in a user name.

It opened with "admin" in the user box, which told anyone who reached the
panel's address the administrator's account name and left only the password
to guess (operator, 2026-12-02: "Không được điền sẵn admin ở ô user").
"""
from pathlib import Path

APP = (Path(__file__).resolve().parents[3] / "frontend" / "src" / "App.jsx").read_text(encoding="utf-8")


def test_the_sign_in_user_box_starts_empty():
    assert "const [username, setUsername] = useState('');" in APP
    assert "const [username, setUsername] = useState('admin')" not in APP
