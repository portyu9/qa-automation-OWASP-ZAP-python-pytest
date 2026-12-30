"""The existing regression fixture keeps API/UI behavior while enforcing headers."""
import pytest

from mock.server import create_app


@pytest.mark.parametrize("path,status", [("/health", 200), ("/posts", 200),
    ("/posts/1?probe=safe", 200), ("/ui", 200), ("/ui/details", 200), ("/missing", 404)])
def test_security_headers_cover_success_and_error_responses(path: str, status: int) -> None:
    response = create_app().test_client().get(path)
    assert response.status_code == status
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Content-Security-Policy"] == (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )


def test_ignored_probe_does_not_change_the_api_contract() -> None:
    client = create_app().test_client()
    assert client.get("/posts/1").json == client.get("/posts/1?probe=safe").json
