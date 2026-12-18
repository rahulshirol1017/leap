from datetime import date, timedelta
from typing import Any, Callable
from fastapi import APIRouter, File, Form, Request, Response, UploadFile
from fastapi.responses import HTMLResponse
from backend.services import (
    book_appointment, get_available_slots, get_customer_overview, get_notifications, get_rules, mark_all_notifications_read,
    pay_penalty, register_equipment, report_equipment_status, resubmit_corrected_documents, save_or_submit_application,
    submit_corrective_action, submit_customer_renewal, submit_equipment_readiness_declaration, submit_fire_safety_training,
    update_equipment_recommendation_progress, upload_application_document, upload_equipment_compliance_evidence,
)
from frontend.web.deps import get_session_user, render_flash_oob, templates, unauthorized_response

router = APIRouter()
BUILDING_TYPES = ['Commercial', 'Industrial', 'Institutional / Healthcare', 'Storage / Warehouse', 'Residential High-Rise', 'Assembly / Hospitality']
EQUIPMENT_CATEGORIES = ['Fire Extinguisher', 'Fire Alarm', 'Sprinkler System', 'Fire Hydrant', 'Emergency Lighting']
CUSTOMER_TABS = [('applications', 'Issue NOC'), ('issued-nocs', 'NOC'), ('renewal', 'Renewal of NOC')]
_TAB_TEMPLATES = {slug: f"customer/{slug.replace('-', '_')}.html" for slug, _ in CUSTOMER_TABS}
_STAGE_MAP = {
    'Draft': 0, 'Application Submitted': 1, 'Under Document Verification': 2, 'Document Corrections Required': 2,
    'Documents Verified': 3, 'Physical Verification Pending': 3, 'Physical Appointment Booked': 3,
    'First Inspection Report Submitted': 4, 'First Inspection Corrections Required': 4,
    'Equipment Installation Pending': 5, 'Readiness & Training Verification Pending': 5,
    'Second Inspection Pending': 6, 'Second Appointment Booked': 6, 'Second Inspection Unsuccessful': 6,
    'Second Inspection Corrections Required': 6, 'Physical Inspection Completed': 6, 'Physical Inspection Unsuccessful': 6,
    'Final Inspection Report Submitted': 7, 'Final Inspection Approved': 7, 'Final Inspection Rejected': 7,
    'Pending Final Headquarters Approval': 7, 'NOC Approved': 8, 'NOC Issued': 8, 'NOC Issuance Rejected': 7, 'Rejected': 2,
}
_STAGE_LABELS = ['1. Submitted', '2. HQ Doc Review', '3. 1st Inspection', '4. 1st HQ Review', '5. Equip & Training', '6. 2nd Practical Trial', '7. Final HQ Approval', '8. NOC Issued']
_BLOCKED_STATUSES = frozenset({'Document Corrections Required', 'First Inspection Corrections Required', 'Second Inspection Unsuccessful', 'Second Inspection Corrections Required', 'Physical Inspection Unsuccessful', 'Final Inspection Rejected', 'NOC Issuance Rejected', 'Rejected'})


def _doc_gate_summary(docs: list[dict[str, Any]]) -> dict[str, Any]:
    pending = [d for d in docs if d['status'] == 'Uploaded']
    deficient = [d for d in docs if d['status'] == 'Deficient' and not any(o['category'] == d['category'] and o['id'] > d['id'] and o['status'] in ('Uploaded', 'Verified') for o in docs)]
    verified = [d for d in docs if d['status'] == 'Verified']
    return {'total': len(docs), 'pending': pending, 'deficient': deficient, 'verified': verified, 'all_verified': bool(docs) and not pending and not deficient}


def build_customer_context(user: dict[str, Any], *, active_tab: str = 'applications', app_id: str = '', edit_app_id: str = '', app_type: str = 'new', replacing_eq_id: str = '', report_eq_id: str = '', ca_viol_id: int | None = None, slot_date1: str = '', slot_date2: str = '') -> dict[str, Any]:
    overview, notifications = get_customer_overview(user), get_notifications(user)
    applications = overview['applications']
    active_apps = [a for a in applications if a['status'] != 'Draft']
    ts_map, docs_by_app, ca_by_viol = overview.get('twoStageByApp', {}), {}, {}
    for d in overview['documents']:
        docs_by_app.setdefault(d['application_id'], []).append(d)
    for ca in overview['correctiveActions']:
        ca_by_viol.setdefault(int(ca['violation_id']), []).append(ca)
    app_gates = {a['id']: _doc_gate_summary(docs_by_app.get(a['id'], [])) for a in applications}
    edit_app = next((a for a in applications if a['id'] == edit_app_id), None) if edit_app_id else None
    up_id = edit_app['id'] if edit_app else (app_id or (applications[0]['id'] if applications else ''))
    focus_app = next((a for a in active_apps if a['id'] == app_id), active_apps[0] if active_apps else None)

    s1_open, s2_open, s1_lock, s2_lock = [], [], [], []
    for a in active_apps:
        gate, ts = app_gates[a['id']], ts_map.get(a['id'], {})
        has_s2 = any(ap['application_id'] == a['id'] and int(ap.get('inspection_stage') or 1) == 2 and ap['status'] == 'Scheduled' for ap in overview['appointments'])
        if a['status'] in ('Documents Verified', 'Physical Verification Pending', 'First Inspection Corrections Required') and gate['all_verified']:
            s1_open.append(a)
        elif a['status'] in ('Application Submitted', 'Under Document Verification', 'Document Corrections Required'):
            s1_lock.append({'app': a, 'gate': gate})
        elif ts.get('secondInspectionUnlocked') and a['status'] in ('First Inspection Report Submitted', 'Equipment Installation Pending', 'Readiness & Training Verification Pending', 'Second Inspection Pending', 'Second Inspection Corrections Required') and not has_s2:
            s2_open.append(a)
        elif a['status'] in ('Equipment Installation Pending', 'Readiness & Training Verification Pending'):
            s2_lock.append({'app': a, 'ts': ts})

    def_date = (date.today() + timedelta(days=2)).isoformat()
    d1, d2 = slot_date1 or def_date, slot_date2 or def_date
    cur_idx, is_blk = (_STAGE_MAP.get(focus_app['status'], 1), focus_app['status'] in _BLOCKED_STATUSES) if focus_app else (0, False)
    focus_stages = [{'label': lbl, 'css': 'gov-stage-done' if (i < cur_idx or (i == 8 and focus_app['status'] in ('NOC Approved', 'NOC Issued'))) else (('gov-stage-err' if is_blk else 'gov-stage-cur') if i == cur_idx else 'gov-stage-pend')} for i, lbl in enumerate(_STAGE_LABELS, start=1)] if focus_app else []
    return {
        'page_title': 'Fire NOC Customer Portal', 'user': user, 'customer': overview['customer'], 'overview': overview, 'notifications': notifications,
        'unread_count': sum(1 for n in notifications if n['is_read'] == 0), 'applications': applications, 'active_apps': active_apps,
        'docs_by_app': docs_by_app, 'app_gates': app_gates, 'edit_app': edit_app, 'app_type': edit_app['type'] if edit_app else app_type,
        'upload_target_app': next((a for a in applications if a['id'] == up_id), None), 'upload_target_docs': docs_by_app.get(up_id, []) if up_id else [],
        'upload_target_gate': app_gates.get(up_id), 'focus_app': focus_app, 'focus_stages': focus_stages, 'two_stage_map': ts_map,
        'selected_ts': ts_map.get(focus_app['id'], {}) if focus_app else {}, 'latest_noc': overview['nocs'][0] if overview['nocs'] else None,
        'has_expired_noc': bool(overview['nocs'] and overview['nocs'][0]['status'] == 'Expired'),
        'latest_app': applications[0] if applications else None, 'primary_est': overview['establishments'][0] if overview['establishments'] else None,
        'phys_appts': [ap for ap in overview['appointments'] if ap['activity_type'] == 'physical_inspection'],
        'stage1_unlocked': s1_open, 'stage2_unlocked': s2_open, 'stage1_locked_docs': s1_lock, 'stage2_locked': s2_lock, 'slot_date1': d1, 'slot_date2': d2,
        'avail_slots1': [s['time'] for s in get_available_slots(user, d1, 'physical_inspection') if s['available']],
        'avail_slots2': [s['time'] for s in get_available_slots(user, d2, 'physical_inspection') if s['available']],
        'replacing_eq_id': replacing_eq_id, 'report_eq_id': report_eq_id, 'ca_viol_id': ca_viol_id, 'ca_by_viol': ca_by_viol,
        'rules_cfg': {r['key']: r['value'] for r in get_rules(user)},
        'tabs': CUSTOMER_TABS, 'active_tab': active_tab, 'building_types': BUILDING_TYPES, 'equipment_categories': EQUIPMENT_CATEGORIES,
        'today_iso': date.today().isoformat(), 'default_exp_iso': (date.today() + timedelta(days=730)).isoformat(),
    }


def _render_customer_partial(request: Request, user: dict[str, Any], tab: str, *, banner: str = '', error: str = '', **kwargs: Any) -> HTMLResponse:
    if tab not in _TAB_TEMPLATES:
        tab = 'applications'
    ctx = build_customer_context(user, active_tab=tab, **kwargs)
    if not request.headers.get('HX-Request'):
        ctx.update({'flash_banner': banner, 'flash_error': error})
        return templates.TemplateResponse(request, 'customer/portal.html', ctx)
    return HTMLResponse(content=templates.get_template(_TAB_TEMPLATES[tab]).render({'request': request, **ctx}) + templates.get_template('customer/nav_oob.html').render({'request': request, **ctx}) + render_flash_oob(banner, error))


def _cust_action(request: Request, tab: str, fn: Callable[[dict[str, Any]], tuple[str, dict[str, Any]]], *, err_kwargs: dict[str, Any] | None = None) -> Response:
    user = get_session_user(request, 'customer')
    if not user:
        return unauthorized_response(request, '/')
    try:
        msg, ok_kw = fn(user)
        return _render_customer_partial(request, user, tab, banner=msg, **ok_kw)
    except Exception as exc:
        return _render_customer_partial(request, user, tab, error=str(exc), **(err_kwargs or {}))


@router.get('/', response_class=HTMLResponse)
def customer_home(request: Request, tab: str = 'applications', app_id: str = '', edit_app_id: str = '') -> Response:
    user = get_session_user(request, 'customer')
    if not user:
        return templates.TemplateResponse(request, 'auth_customer.html', {'page_title': 'Fire NOC Customer Portal — Sign In', 'mode': 'login', 'error': '', 'success': ''})
    return templates.TemplateResponse(request, 'customer/portal.html', build_customer_context(user, active_tab=tab if tab in _TAB_TEMPLATES else 'applications', app_id=app_id, edit_app_id=edit_app_id))


@router.get('/customer/tab/{tab}', response_class=HTMLResponse)
def customer_tab(request: Request, tab: str, app_id: str = '', edit_app_id: str = '', app_type: str = 'new', replacing_eq_id: str = '', report_eq_id: str = '', ca_viol_id: str = '') -> Response:
    user = get_session_user(request, 'customer')
    return _render_customer_partial(request, user, tab, app_id=app_id, edit_app_id=edit_app_id, app_type=app_type, replacing_eq_id=replacing_eq_id, report_eq_id=report_eq_id, ca_viol_id=int(ca_viol_id) if ca_viol_id.isdigit() else None) if user else unauthorized_response(request, '/')


@router.post('/customer/notifications/read-all', response_class=HTMLResponse)
def customer_read_all_notifications(request: Request) -> Response:
    return _cust_action(request, 'applications', lambda u: (mark_all_notifications_read(u), ('All notifications marked as read.', {}))[1])


@router.post('/customer/applications/save', response_class=HTMLResponse)
async def customer_save_application(request: Request, application_id: str = Form(''), app_type: str = Form('new'), action: str = Form('submit'), applicant_name: str = Form(''), contact_phone: str = Form(''), contact_email: str = Form(''), establishment_name: str = Form(''), establishment_address: str = Form(''), building_type: str = Form('Commercial'), building_usage: str = Form('General'), area_sqft: int = Form(1000), floors: int = Form(1), occupancy_count: int = Form(10), safety_arrangements: str = Form(''), file: UploadFile | None = File(None)) -> Response:
    raw = await file.read() if (file and file.filename) else None
    fname, mime = (file.filename or 'building_plan.pdf', file.content_type or 'application/octet-stream') if (file and file.filename) else ('', '')
    def _do(u: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if not raw:
            raise ValueError('Please upload the Building Plan document.')
        res = save_or_submit_application(u, application_id=application_id or None, app_type=app_type, action='submit', applicant_name=applicant_name, contact_phone=contact_phone, contact_email=contact_email or u.get('email', ''), establishment_name=establishment_name, establishment_address=establishment_address, building_type=building_type, building_usage=building_usage, area_sqft=int(area_sqft), floors=int(floors), occupancy_count=int(occupancy_count), safety_arrangements=safety_arrangements)
        upload_application_document(u, res['applicationId'], 'Building Floor Plan', fname, mime, raw)
        return f"Application {res['applicationId']} submitted with Building Plan ({fname}).", {'app_id': res['applicationId']}
    return _cust_action(request, 'applications', _do, err_kwargs={'edit_app_id': application_id, 'app_type': app_type})


@router.post('/customer/applications/{app_id}/documents', response_class=HTMLResponse)
async def customer_upload_doc(request: Request, app_id: str, category: str = Form(...), file: UploadFile = File(...)) -> Response:
    raw = await file.read()
    def _do(u: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        res = upload_application_document(u, app_id, category, file.filename or 'document.pdf', file.content_type or '', raw)
        return f'Document "{res["fileName"]}" uploaded to {app_id} under {category}.', {'app_id': app_id, 'edit_app_id': app_id}
    return _cust_action(request, 'applications', _do, err_kwargs={'app_id': app_id, 'edit_app_id': app_id})


@router.post('/customer/applications/{app_id}/resubmit', response_class=HTMLResponse)
def customer_resubmit_docs(request: Request, app_id: str) -> Response:
    return _cust_action(request, 'applications', lambda u: (resubmit_corrected_documents(u, app_id), (f'Corrected documents for {app_id} resubmitted to Headquarters for verification.', {'app_id': app_id}))[1], err_kwargs={'app_id': app_id, 'edit_app_id': app_id})


@router.get('/customer/slots', response_class=HTMLResponse)
def customer_slots_partial(request: Request, stage: int = 1, slot_date: str = '') -> Response:
    user = get_session_user(request, 'customer')
    if not user:
        return unauthorized_response(request, '/')
    slots = [s['time'] for s in get_available_slots(user, slot_date or (date.today() + timedelta(days=2)).isoformat(), 'physical_inspection') if s['available']]
    return HTMLResponse(''.join(f'<option value="{s}">{s}</option>' for s in slots).join(['<select name="slot_time" required>', '</select>']) if slots else '<div class="gov-alert gov-alert-warn">No physical inspection slots available on this date.</div>')


@router.post('/customer/appointments/book', response_class=HTMLResponse)
def customer_book_appointment(request: Request, application_id: str = Form(...), inspection_stage: int = Form(1), slot_date: str = Form(...), slot_time: str = Form('')) -> Response:
    return _cust_action(request, 'applications', lambda u: (book_appointment(u, application_id, 'physical_inspection', slot_date, slot_time, inspection_stage=int(inspection_stage)), (f"{'First' if int(inspection_stage) == 1 else 'Second'} Physical Inspection applied for {slot_date}.", {'app_id': application_id}))[1], err_kwargs={'app_id': application_id})


@router.post('/customer/renewals/submit', response_class=HTMLResponse)
async def customer_submit_renewal(request: Request, video: UploadFile = File(...)) -> Response:
    raw = await video.read()
    def _do(u: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        res = submit_customer_renewal(u, video.filename or 'inspection.mp4', video.content_type or 'video/mp4', raw)
        return f"NOC Renewal {res['applicationId']} submitted with {res['fileName']}.", {}
    return _cust_action(request, 'renewal', _do)


@router.post('/customer/equipment-compliance/progress/{rec_id}', response_class=HTMLResponse)
def customer_update_rec_progress(request: Request, rec_id: int, application_id: str = Form(...), installed_quantity: int = Form(0), customer_status: str = Form('Installed'), customer_notes: str = Form('')) -> Response:
    return _cust_action(request, 'equipment-compliance', lambda u: (update_equipment_recommendation_progress(u, rec_id, int(installed_quantity), customer_status, customer_notes), (f'Updated equipment progress ({customer_status}).', {'app_id': application_id}))[1], err_kwargs={'app_id': application_id})


@router.post('/customer/equipment-compliance/evidence/{app_id}', response_class=HTMLResponse)
async def customer_upload_eq_evidence(request: Request, app_id: str, evidence_stage: str = Form(...), recommendation_id: str = Form(''), caption: str = Form(''), file: UploadFile = File(...)) -> Response:
    raw, rec_int = await file.read(), int(recommendation_id) if recommendation_id.isdigit() else None
    return _cust_action(request, 'equipment-compliance', lambda u: (upload_equipment_compliance_evidence(u, app_id, evidence_stage, file.filename or 'evidence.jpg', file.content_type or '', raw, recommendation_id=rec_int, caption=caption), (f'Uploaded "{file.filename}" for {app_id}.', {'app_id': app_id}))[1], err_kwargs={'app_id': app_id})


@router.post('/customer/equipment-compliance/training/{app_id}', response_class=HTMLResponse)
async def customer_submit_training(request: Request, app_id: str, trainee_name: str = Form(...), trainee_role: str = Form('Designated Safety Representative'), training_provider: str = Form(''), training_percentage: float = Form(40.0), completion_date: str = Form(...), file: UploadFile | None = File(None)) -> Response:
    raw = await file.read() if (file and file.filename) else None
    fname, mime = (file.filename, file.content_type) if (file and file.filename) else (None, None)
    return _cust_action(request, 'equipment-compliance', lambda u: (submit_fire_safety_training(u, app_id, trainee_name=trainee_name, trainee_role=trainee_role, training_provider=training_provider, training_percentage=float(training_percentage), completion_date=completion_date, file_name=fname, mime_type=mime, raw_bytes=raw), (f'Trainee certificate for "{trainee_name}" submitted for Investigating Officer verification.', {'app_id': app_id}))[1], err_kwargs={'app_id': app_id})


@router.post('/customer/equipment-compliance/readiness/{app_id}', response_class=HTMLResponse)
def customer_declare_readiness(request: Request, app_id: str, notes: str = Form(''), confirmed: str = Form('')) -> Response:
    def _do(u: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if not confirmed:
            raise ValueError('Please check the confirmation declaration box before submitting readiness.')
        submit_equipment_readiness_declaration(u, app_id, notes)
        return f'Final Equipment Readiness Declaration submitted for {app_id}.', {'app_id': app_id}
    return _cust_action(request, 'equipment-compliance', _do, err_kwargs={'app_id': app_id})


@router.post('/customer/equipment/register', response_class=HTMLResponse)
def customer_register_eq(request: Request, name: str = Form(''), category: str = Form(''), quantity: int = Form(1), installation_date: str = Form(''), expiry_date: str = Form(''), document_note: str = Form(''), replacing_equipment_id: str = Form('')) -> Response:
    def _deny(_u: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        raise PermissionError('Only the Investigating Officer can add and verify installed equipment.')
    return _cust_action(request, 'fire-equipment', _deny)


@router.post('/customer/equipment/{eq_id}/report', response_class=HTMLResponse)
def customer_report_eq(request: Request, eq_id: str, report_type: str = Form(...), notes: str = Form('')) -> Response:
    return _cust_action(request, 'fire-equipment', lambda u: (report_equipment_status(u, eq_id, report_type, notes), (f'Equipment {eq_id} status reported. Submit replacement equipment details below.', {'replacing_eq_id': eq_id}))[1], err_kwargs={'report_eq_id': eq_id})


@router.post('/customer/violations/{viol_id}/corrective-action', response_class=HTMLResponse)
async def customer_submit_ca(request: Request, viol_id: int, submission_notes: str = Form(...), file: UploadFile | None = File(None)) -> Response:
    raw = await file.read() if (file and file.filename) else None
    fname, mime = (file.filename, file.content_type) if (file and file.filename) else (None, None)
    return _cust_action(request, 'violations', lambda u: (submit_corrective_action(u, viol_id, submission_notes, fname, mime, raw), (f'Corrective action submitted for Violation #{viol_id}.', {}))[1], err_kwargs={'ca_viol_id': viol_id})


@router.post('/customer/penalties/{penalty_id}/pay', response_class=HTMLResponse)
def customer_pay_penalty(request: Request, penalty_id: int) -> Response:
    return _cust_action(request, 'violations', lambda u: (f'Penalty #{penalty_id} paid. Treasury Reference: {pay_penalty(u, penalty_id)}', {}))
