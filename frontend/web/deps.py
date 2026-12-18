import html
import os
import secrets
from typing import Any

from fastapi import Request, Response
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from backend.auth import load_auth_user
from backend.db import APP_ROOT, DB_PATH
from backend.media_preview import (
    document_status_label,
    format_file_size,
    format_file_type,
    status_badge_html,
)

CUSTOMER_COOKIE = 'fnoc_cust_session'
ADMIN_COOKIE = 'fnoc_admin_session'
COOKIE_MAX_AGE = 60 * 60 * 24 * 7
TEMPLATES_DIR = APP_ROOT / 'frontend' / 'templates'


def _get_session_secret() -> str:
    env_sec = os.environ.get('FIRE_NOC_SESSION_SECRET', '').strip()
    if env_sec:
        return env_sec
    sec_file = DB_PATH.parent / '.session_secret'
    if sec_file.is_file():
        existing = sec_file.read_text(encoding='utf-8').strip()
        if existing:
            return existing
    generated = secrets.token_hex(32)
    sec_file.parent.mkdir(parents=True, exist_ok=True)
    sec_file.write_text(generated, encoding='utf-8')
    try:
        os.chmod(sec_file, 0o600)
    except OSError:
        pass
    return generated


def _serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_get_session_secret(), salt=salt)


def set_portal_cookie(response: Response, portal: str, user_id: int) -> None:
    cookie_name = CUSTOMER_COOKIE if portal == 'customer' else ADMIN_COOKIE
    token = _serializer(f'fnoc-{portal}').dumps({'uid': int(user_id), 'portal': portal})
    response.set_cookie(key=cookie_name, value=token, max_age=COOKIE_MAX_AGE, httponly=True, samesite='lax', path='/')


def clear_portal_cookie(response: Response, portal: str) -> None:
    response.delete_cookie(key=CUSTOMER_COOKIE if portal == 'customer' else ADMIN_COOKIE, path='/')


def get_session_user(request: Request, portal: str) -> dict[str, Any] | None:
    cookie_name = CUSTOMER_COOKIE if portal == 'customer' else ADMIN_COOKIE
    token = request.cookies.get(cookie_name)
    if not token:
        return None
    try:
        payload = _serializer(f'fnoc-{portal}').loads(token, max_age=COOKIE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    uid = payload.get('uid')
    if not uid or payload.get('portal') != portal:
        return None
    user = load_auth_user(int(uid))
    if not user:
        return None
    if portal == 'customer' and user.get('role') != 'customer':
        return None
    if portal == 'admin' and user.get('role') not in ('admin', 'officer'):
        return None
    return user


def unauthorized_response(request: Request, redirect_to: str) -> Response:
    if request.headers.get('HX-Request'):
        resp = HTMLResponse('', status_code=200)
        resp.headers['HX-Redirect'] = redirect_to
        return resp
    resp = Response(status_code=303)
    resp.headers['Location'] = redirect_to
    return resp


def render_flash_oob(banner: str = '', error: str = '') -> str:
    parts = []
    if banner:
        parts.append(f'<div class="gov-alert gov-alert-success" role="status">{html.escape(banner)}</div>')
    if error:
        parts.append(f'<div class="gov-alert gov-alert-error" role="alert">{html.escape(error)}</div>')
    return f'<div id="flash-area" hx-swap-oob="innerHTML">{"".join(parts)}</div>'


def build_templates() -> Jinja2Templates:
    tpl = Jinja2Templates(directory=str(TEMPLATES_DIR))
    tpl.env.filters['status_badge'] = status_badge_html
    tpl.env.filters['doc_status_label'] = document_status_label
    tpl.env.filters['file_size'] = format_file_size
    tpl.env.filters['file_type'] = lambda doc: format_file_type(
        doc.get('mime_type') or doc.get('evidence_mime_type'),
        doc.get('file_name') or doc.get('evidence_file_name'),
    )
    return tpl


templates = build_templates()
