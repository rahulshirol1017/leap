import hashlib, io, mimetypes
from pathlib import Path
from typing import Any
from urllib.parse import quote
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from PIL import Image
from backend.auth import can_access_customer_record, resolve_safe_upload_path
from backend.db import get_connection
from backend.media_preview import document_status_label, format_file_size, format_file_type, generate_noc_certificate_html
from frontend.web.deps import get_session_user, templates, unauthorized_response

router = APIRouter()
_EVIDENCE_STAGE_LABELS = {
    'first_inspection_photo': 'Stage 1 Assessment Photo', 'customer_equipment_photo': 'Installed Equipment Photo',
    'customer_equipment_certificate': 'Equipment Certificate', 'second_inspection_photo': 'Stage 2 Trial Photo',
    'second_inspection_video': 'Stage 2 Practical Trial Video',
}
_VIDEO_MIMES = {'MP4': 'video/mp4', 'MOV': 'video/mp4', 'WEBM': 'video/webm', 'AVI': 'video/x-msvideo'}
_MEDIA_TABLE_SPECS = {
    'doc': ('application_documents', 'storage_path', 'file_name', 'Document not found.'),
    'evidence': ('inspection_evidence', 'storage_path', 'file_name', 'Evidence file not found.'),
    'training': ('fire_safety_training_records', 'evidence_storage_path', 'evidence_file_name', 'Training record not found.'),
    'corrective': ('corrective_actions', 'evidence_storage_path', 'evidence_file_name', 'Corrective action evidence not found.'),
}


def _authorize_portal(request: Request, portal: str) -> dict[str, Any]:
    if portal not in ('customer', 'admin'):
        raise HTTPException(status_code=404, detail='Invalid portal scope.')
    user = get_session_user(request, portal)
    if not user:
        raise HTTPException(status_code=401, detail='Authentication required.')
    return user


def _load_media_meta(user: dict[str, Any], kind: str, item_id: int) -> dict[str, Any]:
    spec = _MEDIA_TABLE_SPECS.get(kind)
    if not spec:
        raise ValueError('Unknown media kind.')
    table, path_col, name_col, missing_msg = spec
    conn = get_connection()
    try:
        row = conn.execute(f'SELECT * FROM {table} WHERE id = ?', (item_id,)).fetchone()
        if not row:
            raise LookupError(missing_msg)
        if not can_access_customer_record(conn, user, row['customer_id']):
            raise PermissionError('Access denied.')
        path = resolve_safe_upload_path(row[path_col] or '') if row[path_col] else None
        if not path:
            raise LookupError(missing_msg if not row[path_col] else 'File missing on server.')
        raw, fname = path.read_bytes(), row[name_col] or 'file'
        if kind == 'doc':
            mime, cat, status, status_lbl, note, fsize, up_at = row['mime_type'], row['category'], row['status'], document_status_label(row['status']), row['reviewer_note'] or '', int(row['file_size'] or len(raw)), row['uploaded_at']
        elif kind == 'evidence':
            mime, cat, status, status_lbl, note, fsize, up_at = row['mime_type'], _EVIDENCE_STAGE_LABELS.get(row['evidence_stage'], 'Inspection Evidence'), 'Uploaded', 'Recorded', row['caption'] or '', int(row['file_size'] or len(raw)), row['uploaded_at']
        elif kind == 'training':
            mime, cat, status, status_lbl, note, fsize, up_at = row['evidence_mime_type'] or 'application/pdf', 'Fire Safety Training Certificate', row['completion_status'], row['completion_status'], row['verifier_remarks'] or '', int(row['evidence_file_size'] or len(raw)), row['submitted_at']
        else:
            out = row['verification_outcome'] or ''
            mime, cat, status, status_lbl, note, fsize, up_at = mimetypes.guess_type(fname)[0] or 'application/octet-stream', 'Corrective Action Evidence', 'Verified' if out == 'Resolved' else 'Uploaded', out or 'Uploaded', out, len(raw), row['submitted_at']
        return {'id': item_id, 'kind': kind, 'file_name': fname, 'mime_type': mime, 'raw_bytes': raw, 'disk_path': path, 'file_size': fsize, 'category': cat, 'status': status, 'status_label': status_lbl, 'uploaded_at': up_at, 'reviewer_note': note}
    finally:
        conn.close()


def _build_viewer_context(portal: str, meta: dict[str, Any]) -> dict[str, Any]:
    raw, fname = meta['raw_bytes'], meta['file_name']
    ftype = format_file_type(meta['mime_type'], fname)
    uid = hashlib.sha256(f"{portal}:{meta['kind']}:{meta['id']}:{len(raw)}".encode()).hexdigest()[:12]
    ctx: dict[str, Any] = {'portal': portal, 'meta': meta, 'ftype': ftype, 'uid': uid, 'fsize': format_file_size(meta['file_size']), 'raw_url': f"/media/{portal}/raw/{meta['kind']}/{meta['id']}", 'preview_error': '', 'img_dims': '', 'video_mime': 'video/mp4'}
    if not raw:
        ctx['preview_error'] = 'This document file is empty and cannot be previewed.'
    elif ftype == 'PDF':
        if not raw.startswith(b'%PDF'):
            ctx['preview_error'] = 'Inline PDF preview unavailable (invalid PDF header). Use Download to inspect.'
    elif ftype in ('PNG', 'JPEG'):
        try:
            with Image.open(io.BytesIO(raw)) as img:
                ctx['img_dims'] = f'{img.size[0]} x {img.size[1]} px'
        except Exception:
            ctx['preview_error'] = 'Inline image preview is unavailable (file may be invalid). Use Download below.'
    elif ftype in _VIDEO_MIMES:
        ctx['video_mime'] = _VIDEO_MIMES[ftype]
    else:
        ctx['preview_error'] = 'Inline preview supports PDF, PNG, JPEG, and Video (MP4, MOV, WEBM) files. Use Download below.'
    return ctx


def _render_media_view(request: Request, portal: str, kind: str, item_id: int, modal: bool) -> Response:
    try:
        user = _authorize_portal(request, portal)
    except HTTPException:
        return unauthorized_response(request, '/' if portal == 'customer' else '/admin')
    try:
        return templates.TemplateResponse(request, 'partials/preview_modal.html' if modal else 'partials/media_viewer_inline.html', _build_viewer_context(portal, _load_media_meta(user, kind, item_id)))
    except Exception as exc:
        if modal:
            return HTMLResponse(f'<dialog open id="preview-dialog"><article class="gov-modal"><header><strong>Preview Unavailable</strong><button type="button" class="outline secondary" onclick="closePreviewModal()">Close</button></header><div class="gov-alert gov-alert-error">{exc}</div></article></dialog>')
        return HTMLResponse(f'<div class="gov-alert gov-alert-warn">Could not load inline preview: {exc}</div>')


@router.get('/media/{portal}/preview/{kind}/{item_id}', response_class=HTMLResponse)
def media_preview_modal(request: Request, portal: str, kind: str, item_id: int) -> Response:
    return _render_media_view(request, portal, kind, item_id, True)


@router.get('/media/{portal}/inline/{kind}/{item_id}', response_class=HTMLResponse)
def media_preview_inline(request: Request, portal: str, kind: str, item_id: int) -> Response:
    return _render_media_view(request, portal, kind, item_id, False)


@router.get('/media/{portal}/raw/{kind}/{item_id}')
def media_raw_download(request: Request, portal: str, kind: str, item_id: int, inline: int = 0) -> Response:
    user = _authorize_portal(request, portal)
    try:
        meta = _load_media_meta(user, kind, item_id)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    fname, mime = meta['file_name'] or 'download', meta['mime_type'] or mimetypes.guess_type(meta['file_name'] or '')[0] or 'application/octet-stream'
    headers = {'Content-Disposition': f"{'inline' if inline == 1 else 'attachment'}; filename*=UTF-8''{quote(fname)}"}
    if meta.get('disk_path') and meta['disk_path'].is_file():
        return FileResponse(path=str(meta['disk_path']), media_type=mime, headers=headers)
    return Response(content=meta['raw_bytes'], media_type=mime, headers=headers)


@router.get('/noc/certificate/{portal}/{noc_id}')
def noc_certificate_view(request: Request, portal: str, noc_id: int, download: int = 0) -> Response:
    try:
        user = _authorize_portal(request, portal)
    except HTTPException:
        return unauthorized_response(request, '/' if portal == 'customer' else '/admin')
    conn = get_connection()
    try:
        noc = conn.execute('SELECT n.*, c.full_name as customer_name, e.name as establishment_name, e.address as establishment_address, e.building_type FROM noc_records n JOIN customers c ON c.id=n.customer_id JOIN establishments e ON e.id=n.establishment_id WHERE n.id=?', (noc_id,)).fetchone()
        if not noc:
            raise HTTPException(status_code=404, detail='NOC record not found.')
        if not can_access_customer_record(conn, user, noc['customer_id']):
            raise HTTPException(status_code=403, detail='Access denied.')
        noc_d = dict(noc)
        if download == 1:
            dl = f"{noc_d['noc_number']}_{noc_d['customer_id']}.html"
            return Response(content=generate_noc_certificate_html(noc_d, noc_d['customer_name']).encode('utf-8'), media_type='text/html; charset=utf-8', headers={'Content-Disposition': f'attachment; filename="{dl}"'})
        return templates.TemplateResponse(request, 'partials/noc_certificate.html', {'portal': portal, 'noc': noc_d})
    finally:
        conn.close()
