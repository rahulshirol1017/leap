from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse

from backend.services import (
    complete_password_reset,
    get_bootstrap_status,
    login_user,
    register_customer,
    request_password_reset,
    setup_admin,
)
from frontend.web.deps import clear_portal_cookie, set_portal_cookie, templates

router = APIRouter()


def _auth_redirect(request: Request, url: str, portal: str | None = None, user_id: int | None = None) -> Response:
    if request.headers.get('HX-Request'):
        resp: Response = HTMLResponse('', status_code=200)
        resp.headers['HX-Redirect'] = url
    else:
        resp = RedirectResponse(url=url, status_code=303)
    if portal and user_id is not None:
        set_portal_cookie(resp, portal, user_id)
    return resp


def _panel(request: Request, portal: str, mode: str, *, error: str = '', success: str = '', full_on_non_htmx: bool = False) -> Response:
    ctx: dict[str, object] = {'mode': mode, 'error': error, 'success': success}
    if portal == 'admin':
        ctx['needs_admin'] = get_bootstrap_status()['needsAdminSetup']
    if full_on_non_htmx and not request.headers.get('HX-Request'):
        title = 'Fire NOC Customer Portal — Sign In' if portal == 'customer' else 'Fire NOC Department Portal — Sign In'
        return templates.TemplateResponse(request, f'auth_{portal}.html', {'page_title': title, **ctx}, status_code=400)
    return templates.TemplateResponse(request, f'partials/auth_{portal}_panel.html', ctx)


@router.get('/auth/customer/mode/{mode}', response_class=HTMLResponse)
def customer_auth_mode(request: Request, mode: str) -> Response:
    return _panel(request, 'customer', mode if mode in ('login', 'register', 'reset') else 'login')


@router.post('/auth/customer/login', response_class=HTMLResponse)
def customer_login_post(request: Request, email: str = Form(''), password: str = Form('')) -> Response:
    try:
        user = login_user(email, password, allowed_roles=('customer',))
        return _auth_redirect(request, '/', portal='customer', user_id=int(user['id']))
    except Exception as exc:
        return _panel(request, 'customer', 'login', error=str(exc), full_on_non_htmx=True)


@router.post('/auth/customer/register', response_class=HTMLResponse)
def customer_register_post(
    request: Request, name: str = Form(''), email: str = Form(''), phone: str = Form(''), address: str = Form(''), password: str = Form(''),
) -> Response:
    try:
        user = register_customer(name, email, phone, address, password)
        return _auth_redirect(request, '/', portal='customer', user_id=int(user['id']))
    except Exception as exc:
        return _panel(request, 'customer', 'register', error=str(exc))


@router.post('/auth/customer/reset-request', response_class=HTMLResponse)
def customer_reset_request_post(request: Request, email: str = Form('')) -> Response:
    try:
        return _panel(request, 'customer', 'reset', success=request_password_reset(email))
    except Exception as exc:
        return _panel(request, 'customer', 'reset', error=str(exc))


@router.post('/auth/customer/reset-complete', response_class=HTMLResponse)
def customer_reset_complete_post(
    request: Request, email: str = Form(''), code: str = Form(''), new_password: str = Form(''),
) -> Response:
    try:
        return _panel(request, 'customer', 'reset', success=complete_password_reset(email, code, new_password))
    except Exception as exc:
        return _panel(request, 'customer', 'reset', error=str(exc))


@router.post('/auth/customer/logout')
def customer_logout(request: Request) -> Response:
    resp = _auth_redirect(request, '/')
    clear_portal_cookie(resp, 'customer')
    return resp


@router.get('/auth/admin/mode/{mode}', response_class=HTMLResponse)
def admin_auth_mode(request: Request, mode: str) -> Response:
    needs_admin = get_bootstrap_status()['needsAdminSetup']
    if mode not in ('login', 'reset', 'setup') or (mode == 'setup' and not needs_admin):
        mode = 'setup' if needs_admin else 'login'
    return _panel(request, 'admin', mode)


@router.post('/auth/admin/login', response_class=HTMLResponse)
def admin_login_post(request: Request, email: str = Form(''), password: str = Form('')) -> Response:
    try:
        user = login_user(email, password, allowed_roles=('admin', 'officer'))
        return _auth_redirect(request, '/admin', portal='admin', user_id=int(user['id']))
    except Exception as exc:
        return _panel(request, 'admin', 'login', error=str(exc), full_on_non_htmx=True)


@router.post('/auth/admin/setup', response_class=HTMLResponse)
def admin_setup_post(
    request: Request, name: str = Form(''), email: str = Form(''), phone: str = Form(''), password: str = Form(''),
) -> Response:
    try:
        user = setup_admin(name, email, phone, password)
        return _auth_redirect(request, '/admin', portal='admin', user_id=int(user['id']))
    except Exception as exc:
        return _panel(request, 'admin', 'setup', error=str(exc))


@router.post('/auth/admin/reset-request', response_class=HTMLResponse)
def admin_reset_request_post(request: Request, email: str = Form('')) -> Response:
    try:
        return _panel(request, 'admin', 'reset', success=request_password_reset(email))
    except Exception as exc:
        return _panel(request, 'admin', 'reset', error=str(exc))


@router.post('/auth/admin/reset-complete', response_class=HTMLResponse)
def admin_reset_complete_post(
    request: Request, email: str = Form(''), code: str = Form(''), new_password: str = Form(''),
) -> Response:
    try:
        return _panel(request, 'admin', 'reset', success=complete_password_reset(email, code, new_password))
    except Exception as exc:
        return _panel(request, 'admin', 'reset', error=str(exc))


@router.post('/auth/admin/logout')
def admin_logout(request: Request) -> Response:
    resp = _auth_redirect(request, '/admin')
    clear_portal_cookie(resp, 'admin')
    return resp
