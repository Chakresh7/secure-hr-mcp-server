"""Server-rendered login + consent page for /oauth/authorize.

Every dynamic value is HTML-escaped. No scripts are served, and the CSP forbids them.
"""

from __future__ import annotations

from html import escape
from urllib.parse import urlsplit

from fastapi.responses import HTMLResponse

from app.auth.oauth import AuthorizationRequest

CSRF_COOKIE = "hr_oauth_csrf"


def _security_headers(form_targets: str = "'self'") -> dict[str, str]:
    return {
        "Content-Security-Policy": (
            "default-src 'none'; style-src 'unsafe-inline'; "
            f"form-action {form_targets}; frame-ancestors 'none'; base-uri 'none'"
        ),
        "X-Frame-Options": "DENY",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    }


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem}}
label{{display:block;margin-top:.8rem}}input[type=text],input[type=password]{{width:100%;padding:.4rem}}
.error{{color:#b00020}}ul{{font-size:.9rem}}button{{margin-top:1rem;margin-right:.5rem}}</style>
</head><body>{body}</body></html>"""


def authorize_page(
    request: AuthorizationRequest,
    sealed: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    scopes = "".join(f"<li>{escape(s)}</li>" for s in request.scopes) or "<li>(none)</li>"
    error_html = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    body = f"""
<h1>Sign in</h1>
<p><strong>{escape(request.client_name)}</strong> wants to access the HR MCP server
on your behalf with these permissions (limited to what your account holds):</p>
<ul>{scopes}</ul>
{error_html}
<form method="post" action="/oauth/authorize">
  <input type="hidden" name="auth_request" value="{escape(sealed, quote=True)}">
  <label>Username or email
    <input type="text" name="username" autocomplete="username" required></label>
  <label>Password
    <input type="password" name="password" autocomplete="current-password" required></label>
  <button type="submit" name="action" value="approve">Sign in and allow</button>
  <button type="submit" name="action" value="deny" formnovalidate>Deny</button>
</form>"""
    headers = _security_headers(f"'self' {_origin(request.redirect_uri)}")
    response = HTMLResponse(
        _PAGE.format(title="Sign in", body=body), status_code=status_code, headers=headers
    )
    response.set_cookie(
        CSRF_COOKIE,
        request.csrf,
        max_age=600,
        httponly=True,
        samesite="strict",
        secure=urlsplit(request.redirect_uri).scheme == "https",
        path="/oauth",
    )
    return response


def error_page(message: str, status_code: int = 400) -> HTMLResponse:
    """Shown instead of redirecting when the client or redirect URI is untrusted."""
    body = f'<h1>Authorization error</h1><p class="error">{escape(message)}</p>'
    return HTMLResponse(
        _PAGE.format(title="Authorization error", body=body),
        status_code=status_code,
        headers=_security_headers(),
    )
