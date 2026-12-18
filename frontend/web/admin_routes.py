from datetime import date, timedelta
from typing import Any, Callable
from fastapi import APIRouter, File, Form, Request, Response, UploadFile
from fastapi.responses import HTMLResponse
from backend.services import (
    approve_renewal_noc, assign_officer, complete_stage2_inspection, create_officer, create_violation, execute_compliance_sweep,
    get_customer_profile_360, get_notifications, get_portal_dashboard, get_rules, headquarters_document_decision, hq_decide_noc_issuance,
    hq_review_final_inspection_report, hq_review_first_inspection_report, hq_verify_equipment_readiness,
    initiate_noc_issuance, list_application_documents, list_enforcement_data, list_expired_nocs, list_officers,
    list_physical_appointments, list_portal_applications, list_portal_customers,
    list_portal_follow_ups, list_portal_inspections, list_renewals, mark_all_notifications_read,
    officer_add_application_equipment, officer_verify_recommendation_item,
    record_penalty_payment, register_equipment, review_application_document, review_follow_up_report, start_document_review,
    submit_final_inspection_report, submit_fire_safety_training, submit_first_inspection_report, submit_follow_up_report,
    upload_equipment_compliance_evidence, verify_equipment, verify_fire_safety_training, verify_violation,
)
from frontend.web.deps import get_session_user, render_flash_oob, templates, unauthorized_response

router = APIRouter()
EQUIPMENT_CATEGORIES = ['Fire Extinguisher', 'Fire Alarm', 'Sprinkler System', 'Fire Hydrant', 'Emergency Lighting', 'Fire Suppression / Other']
_ADMIN_BODY_MAP = {
    'dashboard': 'admin/dashboard.html', 'customers': 'admin/customers.html', 'renewals': 'admin/renewals.html',
    'applications': 'admin/applications.html', 'first-verification': 'admin/inspections.html', 'second-verification': 'admin/inspections.html',
    'inspections': 'admin/inspections.html', 'final-hq-approval': 'admin/final_hq_approval.html',
    'expired-nocs': 'admin/expired_nocs.html', 'follow-ups': 'admin/follow_ups.html', 'enforcement': 'admin/enforcement.html',
    'registers': 'admin/registers_notices.html',
}
_DEFAULT_REC_ROWS = [
    {'name': 'Fire Extinguisher', 'cat': 'Fire Extinguisher', 'qty': 1, 'loc': 'Main Entrance', 'spec': ''},
]
_S2_STATUSES = ('Second Inspection Pending', 'Second Appointment Booked', 'Second Inspection Unsuccessful', 'Second Inspection Corrections Required', 'Final Inspection Rejected')


def _admin_nav_items(user: dict[str, Any]) -> list[tuple[str, str]]:
    if user['role'] == 'admin':
        return [
            ('applications', 'Verify Applications'),
            ('first-verification', '1st Physical Verification'),
            ('second-verification', '2nd Physical Verification'),
            ('final-hq-approval', 'Final Submissions'),
            ('expired-nocs', 'Expired NOCs'),
            ('renewals', 'Renewal of NOCs'),
            ('dashboard', 'Overview'),
            ('customers', 'Building Owners'),
            ('registers', 'Registers & Notices'),
        ]
    return [
        ('first-verification', '1st Physical Verification'),
        ('second-verification', '2nd Physical Verification'),
        ('customers', 'Assigned Owners'),
        ('dashboard', 'Overview'),
    ]


def _resolve_admin_partial(ctx: dict[str, Any]) -> dict[str, Any]:
    ctx['admin_partial'] = next((t for k, t in (('selected_customer_id', 'admin/customer_360.html'), ('review_app', 'admin/review_docs.html'), ('initiate_app', 'admin/initiate_noc.html'), ('stage1_insp', 'admin/stage1_form.html'), ('stage2_insp', 'admin/stage2_form.html')) if ctx.get(k)), _ADMIN_BODY_MAP[ctx['section']])
    return ctx


def _build_admin_context(
    user: dict[str, Any], *, section: str = '', subtab: str = 'appts', selected_customer_id: str = '',
    review_app_id: str = '', initiate_app_id: str = '', stage1_insp_id: int | None = None, stage2_insp_id: int | None = None, inline_docs: bool = False,
) -> dict[str, Any]:
    is_admin = user['role'] == 'admin'
    nav_items = _admin_nav_items(user)
    if section not in {s[0] for s in nav_items}:
        section = 'applications' if is_admin else 'first-verification'
    header_title = f'Owner Record / {selected_customer_id}' if selected_customer_id else next((s[1] for s in nav_items if s[0] == section), 'Console')
    rules_list = get_rules(user)
    ctx: dict[str, Any] = {
        'page_title': f'Belagavi Fire Inspection Console — {header_title}', 'user': user, 'is_admin': is_admin, 'is_officer': user['role'] == 'officer',
        'nav_items': nav_items, 'section': section, 'subtab': subtab if subtab in ('appts', 'stage1', 'equip-training', 'stage2') else 'appts',
        'header_title': header_title, 'officers': list_officers(user), 'rules_cfg': {r['key']: r['value'] for r in rules_list}, 'selected_customer_id': selected_customer_id,
        'review_app': None, 'review_docs': [], 'initiate_app': None, 'stage1_insp': None, 'stage2_insp': None, 'inline_docs': inline_docs,
        'equipment_categories': EQUIPMENT_CATEGORIES, 'today_iso': date.today().isoformat(),
        'default_assign_date': (date.today() + timedelta(days=3)).isoformat(), 'default_s2_date': (date.today() + timedelta(days=2)).isoformat(),
        'default_exp_iso': (date.today() + timedelta(days=730)).isoformat(),
    }
    if selected_customer_id:
        prof = get_customer_profile_360(user, selected_customer_id)
        ca_by_viol, docs_by_app, ts_map = {}, {}, prof.get('twoStageByApp', {})
        for ca in prof['correctiveActions']:
            ca_by_viol.setdefault(int(ca['violation_id']), []).append(ca)
        for d in prof['documents']:
            docs_by_app.setdefault(d['application_id'], []).append(d)
        for a in prof['applications']:
            a['eligible_for_noc_initiation'] = bool(ts_map.get(a['id'], {}).get('eligibleForNocInitiation'))
        ctx.update({'prof': prof, 'ca_by_viol': ca_by_viol, 'docs_by_app': docs_by_app})
        return _resolve_admin_partial(ctx)
    if review_app_id and is_admin:
        app_obj = next((a for a in list_portal_applications(user) if a['id'] == review_app_id), None)
        if app_obj:
            ctx.update({'review_app': app_obj, 'review_docs': list_application_documents(user, review_app_id)})
            return _resolve_admin_partial(ctx)
    if initiate_app_id and is_admin:
        app_obj = next((a for a in list_portal_applications(user) if a['id'] == initiate_app_id), None)
        if app_obj:
            ctx.update({'initiate_app': app_obj, 'initiate_docs': list_application_documents(user, initiate_app_id)})
            return _resolve_admin_partial(ctx)
    if stage1_insp_id and not is_admin:
        insp = next((i for i in list_portal_inspections(user) if int(i['id']) == stage1_insp_id), None)
        if insp:
            recs = insp.get('recommendations') or []
            ctx.update({'stage1_insp': insp, 'rec_rows': [{'name': r['equipment_name'], 'cat': r['category'], 'qty': int(r['required_quantity']), 'loc': r['installation_location'], 'spec': r.get('specifications') or ''} for r in recs] if recs else list(_DEFAULT_REC_ROWS)})
            return _resolve_admin_partial(ctx)
    if stage2_insp_id and not is_admin:
        insp = next((i for i in list_portal_inspections(user) if int(i['id']) == stage2_insp_id), None)
        if insp:
            ctx['stage2_insp'] = insp
            return _resolve_admin_partial(ctx)
    if section == 'dashboard':
        ctx.update({'dash': get_portal_dashboard(user), 'notifications': get_notifications(user)})
    elif section == 'customers':
        ctx['customers'] = list_portal_customers(user)
    elif section == 'renewals' and is_admin:
        ctx['renewals'] = list_renewals(user)
    elif section == 'applications':
        ctx['apps'] = list_portal_applications(user)
    elif section in ('inspections', 'first-verification', 'second-verification'):
        insps, all_apps = list_portal_inspections(user), list_portal_applications(user)
        ctx.update({
            'appointments': list_physical_appointments(user),
            's1_inspections': [i for i in insps if int(i.get('inspection_stage') or 1) == 1],
            's2_inspections': [i for i in insps if int(i.get('inspection_stage') or 1) == 2],
            'post_s1_apps': [a for a in all_apps if (a.get('two_stage') or {}).get('firstApproved')],
            's2_ready_apps': [a for a in all_apps if a['status'] in _S2_STATUSES and not any(int(sp.get('inspection_stage') or 1) == 2 and sp.get('application_id') == a['id'] and sp['status'] == 'Scheduled' for sp in insps)],
            'app_docs_map': {i['id']: list_application_documents(user, i['application_id']) for i in insps if i.get('application_id')},
        })
    elif section == 'final-hq-approval' and is_admin:
        apps = list_portal_applications(user)
        pending_hq = [a for a in apps if a['status'] in ('Pending Final Headquarters Approval', 'Final Inspection Approved', 'Final Inspection Report Submitted')]
        ctx.update({'pending_hq': pending_hq, 'decided_hq': [a for a in apps if a['status'] in ('NOC Approved', 'NOC Issued', 'NOC Issuance Rejected')], 'hq_docs_map': {a['id']: list_application_documents(user, a['id']) for a in pending_hq}})
    elif section == 'expired-nocs' and is_admin:
        ctx['expired_nocs'] = list_expired_nocs(user)
    elif section == 'follow-ups':
        ctx['follow_ups'] = list_portal_follow_ups(user)
    elif section == 'enforcement':
        ctx['enf'] = list_enforcement_data(user)
    elif section == 'registers' and is_admin:
        from frontend.web.tools_routes import build_tools_context
        ctx.update(build_tools_context())
    return _resolve_admin_partial(ctx)


def _render_admin_partial(request: Request, user: dict[str, Any], *, section: str = 'dashboard', banner: str = '', error: str = '', **kwargs: Any) -> HTMLResponse:
    ctx = _build_admin_context(user, section=section, **kwargs)
    if not request.headers.get('HX-Request'):
        ctx.update({'flash_banner': banner, 'flash_error': error})
        return templates.TemplateResponse(request, 'admin/portal.html', ctx)
    return HTMLResponse(content=templates.get_template(ctx['admin_partial']).render({'request': request, **ctx}) + templates.get_template('admin/sidebar_oob.html').render({'request': request, **ctx}) + render_flash_oob(banner, error))


def _admin_action(request: Request, fn: Callable[[dict[str, Any]], str], *, section: str = 'dashboard', subtab: str = 'appts', customer_id: str = '', ok_kwargs: dict[str, Any] | None = None, err_kwargs: dict[str, Any] | None = None) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    base = {'selected_customer_id': customer_id} if customer_id else {'section': section, 'subtab': subtab}
    try:
        return _render_admin_partial(request, user, banner=fn(user), **{**base, **(ok_kwargs or {})})
    except Exception as exc:
        return _render_admin_partial(request, user, error=str(exc), **{**base, **(err_kwargs or {})})


async def _read_form_uploads(files: list[Any], default_mime: str, caption: str) -> list[dict[str, Any]]:
    out = []
    for item in files:
        if getattr(item, 'filename', None) and hasattr(item, 'read'):
            raw = await item.read()
            if raw:
                out.append({'fileName': item.filename, 'mimeType': getattr(item, 'content_type', None) or default_mime, 'rawBytes': raw, 'caption': caption})
    return out


@router.get('/admin', response_class=HTMLResponse)
def admin_home(request: Request, section: str = '') -> Response:
    from backend.services import get_bootstrap_status
    user = get_session_user(request, 'admin')
    if not user:
        needs_admin = get_bootstrap_status()['needsAdminSetup']
        return templates.TemplateResponse(request, 'auth_admin.html', {'page_title': 'Fire NOC Department Portal — Sign In', 'mode': 'setup' if needs_admin else 'login', 'needs_admin': needs_admin, 'error': '', 'success': ''})
    return templates.TemplateResponse(request, 'admin/portal.html', _build_admin_context(user, section=section))


@router.get('/admin/section/{section}', response_class=HTMLResponse)
def admin_section(request: Request, section: str, subtab: str = 'appts', inline_docs: int = 0) -> Response:
    user = get_session_user(request, 'admin')
    return _render_admin_partial(request, user, section=section, subtab=subtab, inline_docs=bool(inline_docs)) if user else unauthorized_response(request, '/admin')


@router.get('/admin/customer-360/{customer_id}', response_class=HTMLResponse)
def admin_customer_360(request: Request, customer_id: str, inline_docs: int = 0) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    try:
        return _render_admin_partial(request, user, selected_customer_id=customer_id, inline_docs=bool(inline_docs))
    except Exception as exc:
        return _render_admin_partial(request, user, section='customers', error=str(exc))


@router.post('/admin/notifications/read-all', response_class=HTMLResponse)
def admin_read_all_notifications(request: Request) -> Response:
    return _admin_action(request, lambda u: (mark_all_notifications_read(u), 'All notifications marked as read.')[1], section='dashboard')


@router.post('/admin/officers/create', response_class=HTMLResponse)
def admin_create_officer(request: Request, name: str = Form(...), email: str = Form(...), phone: str = Form(''), badge_number: str = Form(...), designation: str = Form(...), zone: str = Form(...), password: str = Form(...)) -> Response:
    return _admin_action(request, lambda u: f"Department Officer {create_officer(u, name=name, email=email, phone=phone, badge_number=badge_number, designation=designation, zone=zone, password=password)} created.", section='dashboard')


@router.post('/admin/compliance-sweep', response_class=HTMLResponse)
def admin_compliance_sweep(request: Request) -> Response:
    def _do(u: dict[str, Any]) -> str:
        s = execute_compliance_sweep(u)
        return f"Compliance sweep complete: {s['renewalRemindersSent']} renewal reminder(s), {s['expiredNocsProcessed']} expired NOC case(s), {s['overdueFollowUpsEscalated']} follow-up escalation(s), {s['expiringEquipmentAlerts']} equipment alert(s)."
    return _admin_action(request, _do, section='dashboard')


@router.get('/admin/applications/{app_id}/review-docs', response_class=HTMLResponse)
def admin_open_review_docs(request: Request, app_id: str, inline: int = 0) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    try:
        app_obj = next((a for a in list_portal_applications(user) if a['id'] == app_id), None)
        if app_obj and app_obj['status'] == 'Application Submitted' and user['role'] == 'admin':
            start_document_review(user, app_id)
        return _render_admin_partial(request, user, section='applications', review_app_id=app_id, inline_docs=bool(inline))
    except Exception as exc:
        return _render_admin_partial(request, user, section='applications', error=str(exc))


@router.post('/admin/applications/{app_id}/doc-decision', response_class=HTMLResponse)
async def admin_doc_decision(request: Request, app_id: str) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    try:
        form = await request.form()
        action, remarks = str(form.get('action') or 'verify_all'), str(form.get('remarks') or '')
        reviews = [{'id': int(d['id']), 'status': str(form.get(f"doc_status_{d['id']}") or d['status']), 'reviewerNote': str(form.get(f"doc_note_{d['id']}") or '')} for d in list_application_documents(user, app_id)]
        next_st = headquarters_document_decision(user, app_id, action, remarks, doc_reviews=reviews)
        msg = f'Application {app_id} verified! Customer notified to proceed with first physical inspection submission.' if action == 'verify_all' else (f'Document corrections requested for {app_id}. Customer notified.' if action == 'request_corrections' else f'Application {app_id} rejected.')
        return _render_admin_partial(request, user, section='applications', banner=msg)
    except Exception as exc:
        return _render_admin_partial(request, user, section='applications', review_app_id=app_id, error=str(exc))


@router.post('/admin/documents/{doc_id}/review', response_class=HTMLResponse)
def admin_review_single_doc(request: Request, doc_id: int, customer_id: str = Form(...), status: str = Form(...), reviewer_note: str = Form('')) -> Response:
    return _admin_action(request, lambda u: (review_application_document(u, doc_id, status, reviewer_note), f'Document #{doc_id} marked {status}.')[1], customer_id=customer_id)


@router.post('/admin/applications/{app_id}/assign-officer', response_class=HTMLResponse)
def admin_assign_officer_route(request: Request, app_id: str, customer_id: str = Form(...), officer_id: str = Form(...), visit_date: str = Form(''), inspection_stage: str = Form(''), return_to: str = Form('applications'), subtab: str = Form('appts')) -> Response:
    return _admin_action(request, lambda u: (assign_officer(u, officer_id, customer_id, app_id, 'inspection', visit_date or None, inspection_stage=int(inspection_stage) if inspection_stage in ('1', '2') else None), f'Assigned inspecting officer {officer_id} to {app_id}.')[1], section=return_to, subtab=subtab, customer_id=customer_id if return_to == 'customer360' else '')


@router.get('/admin/inspections/rec-row', response_class=HTMLResponse)
def admin_rec_row_fragment(request: Request) -> Response:
    user = get_session_user(request, 'admin')
    return templates.TemplateResponse(request, 'admin/partials/rec_row.html', {'row': {'name': 'Fire Extinguisher', 'cat': 'Fire Extinguisher', 'qty': 1, 'loc': 'Main Entrance', 'spec': ''}, 'equipment_categories': EQUIPMENT_CATEGORIES}) if user else unauthorized_response(request, '/admin')


@router.get('/admin/inspections/{insp_id}/stage1-form', response_class=HTMLResponse)
def admin_stage1_form(request: Request, insp_id: int) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    if user['role'] != 'officer':
        return _render_admin_partial(request, user, section='first-verification', subtab='stage1', error='Only the assigned Investigating Officer can conduct Stage 1 inspections.')
    return _render_admin_partial(request, user, section='first-verification', subtab='stage1', stage1_insp_id=insp_id)


@router.post('/admin/inspections/{insp_id}/stage1', response_class=HTMLResponse)
async def admin_submit_stage1(request: Request, insp_id: int) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    try:
        form = await request.form()
        names, cats, qtys, locs, specs = form.getlist('rec_name'), form.getlist('rec_cat'), form.getlist('rec_qty'), form.getlist('rec_loc'), form.getlist('rec_spec')
        recs = [{'equipmentName': str(nm), 'category': str(cats[i]) if i < len(cats) else 'Fire Extinguisher', 'requiredQuantity': int(qtys[i]) if i < len(qtys) and str(qtys[i]).isdigit() else 1, 'installationLocation': str(locs[i]) if i < len(locs) else '', 'specifications': str(specs[i]) if i < len(specs) else ''} for i, nm in enumerate(names)]
        photos = await _read_form_uploads(form.getlist('photos'), 'image/jpeg', 'Stage 1 Initial Site Assessment Photo')
        rep_id = submit_first_inspection_report(user, insp_id, confirm_password=str(form.get('confirm_password') or ''), building_length_ft=float(form.get('building_length_ft') or 0), building_width_ft=float(form.get('building_width_ft') or 0), building_height_ft=float(form.get('building_height_ft') or 0), total_area_sqft=float(form.get('total_area_sqft') or 0), floor_count=int(form.get('floor_count') or 0), floor_details=str(form.get('floor_details') or ''), usage_details=str(form.get('usage_details') or 'General'), occupancy_details=str(form.get('occupancy_details') or 'Standard'), safety_assessment=str(form.get('safety_assessment') or 'Floor plan added'), inspection_observations=str(form.get('inspection_observations') or 'First inspection completed'), customer_instructions=str(form.get('customer_instructions') or ''), officer_remarks=str(form.get('officer_remarks') or 'Completed'), recommendations=recs, photos=photos)
        return _render_admin_partial(request, user, section='first-verification', subtab='stage1', banner=f'First inspection #{rep_id} completed. Customer notified to proceed with second inspection.')
    except Exception as exc:
        return _render_admin_partial(request, user, section='first-verification', subtab='stage1', stage1_insp_id=insp_id, error=str(exc))


@router.post('/admin/first-reports/{rep_id}/hq-review', response_class=HTMLResponse)
def admin_hq_review_stage1(request: Request, rep_id: int, decision: str = Form(...), remarks: str = Form('')) -> Response:
    return _admin_action(request, lambda u: f'First Inspection Report #{rep_id} reviewed ({hq_review_first_inspection_report(u, rep_id, decision, remarks)}).', section='inspections', subtab='stage1')


@router.post('/admin/applications/{app_id}/verify-readiness', response_class=HTMLResponse)
def admin_verify_readiness(request: Request, app_id: str, decision: str = Form(...), remarks: str = Form('')) -> Response:
    return _admin_action(request, lambda u: f'Equipment installation verification for {app_id} updated -> {hq_verify_equipment_readiness(u, app_id, decision == "approve", remarks)}.', section='inspections', subtab='equip-training')


@router.post('/admin/applications/{app_id}/equipment/add', response_class=HTMLResponse)
def admin_officer_add_app_equipment(request: Request, app_id: str, equipment_name: str = Form(...), category: str = Form('Fire Extinguisher'), quantity: int = Form(1), installation_location: str = Form(...), specifications: str = Form(''), installation_date: str = Form(''), expiry_date: str = Form(''), verification_notes: str = Form('')) -> Response:
    return _admin_action(request, lambda u: (officer_add_application_equipment(u, app_id, equipment_name=equipment_name, category=category, quantity=int(quantity), installation_location=installation_location, specifications=specifications, installation_date=installation_date or None, expiry_date=expiry_date or None, verification_notes=verification_notes), f'Added & verified "{equipment_name}" (Qty {quantity}) for {app_id}.')[1], section='inspections', subtab='equip-training')


@router.post('/admin/equipment-rec/{rec_id}/officer-verify', response_class=HTMLResponse)
def admin_officer_verify_rec(request: Request, rec_id: int, installed_quantity: int = Form(0), verified_installed: str = Form(''), accessible: str = Form(''), location_verified: str = Form(''), condition: str = Form('Working'), notes: str = Form('')) -> Response:
    return _admin_action(request, lambda u: f"Equipment item #{rec_id} marked {officer_verify_recommendation_item(u, rec_id, installed_quantity=int(installed_quantity), verified_installed=bool(verified_installed), accessible=bool(accessible), location_verified=bool(location_verified), condition=condition, notes=notes)} by Investigating Officer.", section='inspections', subtab='equip-training')


@router.post('/admin/applications/{app_id}/equipment/evidence', response_class=HTMLResponse)
async def admin_officer_upload_eq_evidence(request: Request, app_id: str, evidence_stage: str = Form('customer_equipment_photo'), recommendation_id: str = Form(''), caption: str = Form(''), file: UploadFile = File(...)) -> Response:
    raw, rec_int = await file.read(), int(recommendation_id) if recommendation_id.isdigit() else None
    return _admin_action(request, lambda u: (upload_equipment_compliance_evidence(u, app_id, evidence_stage, file.filename or 'evidence.jpg', file.content_type or '', raw, recommendation_id=rec_int, caption=caption), f'Uploaded equipment verification file "{file.filename}" for {app_id}.')[1], section='inspections', subtab='equip-training')


@router.post('/admin/applications/{app_id}/training/add', response_class=HTMLResponse)
async def admin_officer_add_training(request: Request, app_id: str, trainee_name: str = Form(...), trainee_role: str = Form('Designated Safety Representative'), training_provider: str = Form(''), training_percentage: float = Form(40.0), completion_date: str = Form(...), file: UploadFile | None = File(None)) -> Response:
    raw = await file.read() if (file and file.filename) else None
    fname, mime = (file.filename, file.content_type) if (file and file.filename) else (None, None)
    return _admin_action(request, lambda u: (submit_fire_safety_training(u, app_id, trainee_name=trainee_name, trainee_role=trainee_role, training_provider=training_provider, training_percentage=float(training_percentage), completion_date=completion_date, file_name=fname, mime_type=mime, raw_bytes=raw), f'Training record for "{trainee_name}" recorded & verified by Investigating Officer.')[1], section='inspections', subtab='equip-training')


@router.post('/admin/training/{training_id}/verify', response_class=HTMLResponse)
def admin_verify_training(request: Request, training_id: int, decision: str = Form(...), remarks: str = Form('')) -> Response:
    return _admin_action(request, lambda u: f'Trainee certificate #{training_id} marked {verify_fire_safety_training(u, training_id, decision, remarks)} by Investigating Officer.', section='inspections', subtab='equip-training')


@router.get('/admin/inspections/{insp_id}/stage2-form', response_class=HTMLResponse)
def admin_stage2_form(request: Request, insp_id: int) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    if user['role'] != 'officer':
        return _render_admin_partial(request, user, section='inspections', subtab='stage2', error='Only the assigned Investigating Officer can conduct Stage 2 practical trials.')
    return _render_admin_partial(request, user, section='inspections', subtab='stage2', stage2_insp_id=insp_id)


@router.post('/admin/inspections/{insp_id}/stage2', response_class=HTMLResponse)
async def admin_submit_stage2(request: Request, insp_id: int) -> Response:
    user = get_session_user(request, 'admin')
    if not user:
        return unauthorized_response(request, '/admin')
    try:
        form = await request.form()
        insp_obj = next((i for i in list_portal_inspections(user) if int(i['id']) == insp_id), None)
        iv = [{'id': int(r['id']), 'installedQuantity': int(form.get(f"ver_qty_{r['id']}")) if str(form.get(f"ver_qty_{r['id']}") or '').isdigit() else int(r['required_quantity']), 'verifiedInstalled': bool(form.get(f"ver_inst_{r['id']}")), 'accessible': bool(form.get(f"ver_acc_{r['id']}")), 'locationVerified': bool(form.get(f"ver_loc_{r['id']}")), 'condition': str(form.get(f"ver_cond_{r['id']}") or 'Working'), 'notes': str(form.get(f"ver_note_{r['id']}") or '')} for r in ((insp_obj.get('recommendations') or []) if insp_obj else [])]
        ne_names, ne_cats, ne_qtys, ne_locs, ne_specs = form.getlist('new_eq_name'), form.getlist('new_eq_cat'), form.getlist('new_eq_qty'), form.getlist('new_eq_loc'), form.getlist('new_eq_spec')
        new_eqs = [{'equipmentName': str(nm), 'category': str(ne_cats[i]) if i < len(ne_cats) else 'Fire Extinguisher', 'quantity': int(ne_qtys[i]) if i < len(ne_qtys) and str(ne_qtys[i]).isdigit() else 1, 'installationLocation': str(ne_locs[i]) if i < len(ne_locs) else '', 'specifications': str(ne_specs[i]) if i < len(ne_specs) else ''} for i, nm in enumerate(ne_names) if str(nm or '').strip()]
        tr_pct_raw = str(form.get('training_percentage') or '').strip()
        tr_pct = float(tr_pct_raw) if tr_pct_raw else None
        videos = await _read_form_uploads(form.getlist('videos'), 'video/mp4', 'Stage 2 Practical Fire Safety Trial Video')
        photos = await _read_form_uploads(form.getlist('photos'), 'image/jpeg', 'Stage 2 Practical Trial Photo')
        out_val = submit_final_inspection_report(user, insp_id, confirm_password=str(form.get('confirm_password') or ''), trial_date=str(form.get('trial_date') or date.today().isoformat()), trial_time=str(form.get('trial_time') or ''), customer_participant_name=str(form.get('customer_participant_name') or ''), customer_understood_procedures=bool(form.get('customer_understood_procedures')), item_verifications=iv, equipment_verification_summary=str(form.get('equipment_verification_summary') or ''), practical_trial_results=str(form.get('practical_trial_results') or ''), training_verification_summary=str(form.get('training_verification_summary') or ''), officer_observations=str(form.get('officer_observations') or ''), final_recommendations=str(form.get('final_recommendations') or ''), outcome=str(form.get('outcome') or 'Successful'), videos=videos, photos=photos, new_equipments=new_eqs, training_percentage=tr_pct)
        return _render_admin_partial(request, user, section='inspections', subtab='stage2', banner=f'Final Inspection Report & Video submitted for Stage 2 #{insp_id} ({out_val}).')
    except Exception as exc:
        return _render_admin_partial(request, user, section='inspections', subtab='stage2', stage2_insp_id=insp_id, error=str(exc))


@router.post('/admin/final-reports/{rep_id}/hq-review', response_class=HTMLResponse)
def admin_hq_review_stage2(request: Request, rep_id: int, decision: str = Form(...), remarks: str = Form('')) -> Response:
    return _admin_action(request, lambda u: f'Final Inspection Report #{rep_id} reviewed -> {hq_review_final_inspection_report(u, rep_id, decision, remarks)}.', section='inspections', subtab='stage2')


@router.get('/admin/applications/{app_id}/initiate-noc-form', response_class=HTMLResponse)
def admin_initiate_noc_form(request: Request, app_id: str) -> Response:
    user = get_session_user(request, 'admin')
    return _render_admin_partial(request, user, section='applications', initiate_app_id=app_id) if user else unauthorized_response(request, '/admin')


@router.post('/admin/applications/{app_id}/initiate-noc', response_class=HTMLResponse)
def admin_initiate_noc_post(request: Request, app_id: str, remarks: str = Form('')) -> Response:
    return _admin_action(request, lambda u: (initiate_noc_issuance(u, app_id, remarks), f'Application {app_id} submitted for Final Headquarters Approval.')[1], section='applications', err_kwargs={'initiate_app_id': app_id})


@router.post('/admin/inspections/{insp_id}/stage2-verify', response_class=HTMLResponse)
def admin_stage2_verify(request: Request, insp_id: int) -> Response:
    return _admin_action(request, lambda u: f'Second inspection verified & completed for {complete_stage2_inspection(u, insp_id)}. Admin notified.', section='second-verification', subtab='stage2')


@router.post('/admin/applications/{app_id}/hq-noc-decision', response_class=HTMLResponse)
def admin_hq_noc_decision(request: Request, app_id: str, decision: str = Form('approve'), remarks: str = Form(''), validity_months: int = Form(12), expiry_seconds: int = Form(30), return_stage: str = Form('Second Inspection Pending')) -> Response:
    def _do(u: dict[str, Any]) -> str:
        res = hq_decide_noc_issuance(u, app_id, decision, remarks, validity_months=int(validity_months), return_stage=return_stage, expiry_seconds=int(expiry_seconds))
        return f"NOC {res['nocNumber']} issued for {app_id} (expires at {res['expiryDate']})." if decision == 'approve' else (f"Additional information requested for {app_id} (returned to {res['status']})." if decision == 'request_info' else f'NOC issuance rejected for {app_id}.')
    return _admin_action(request, _do, section='final-hq-approval')


@router.post('/admin/renewals/{app_id}/approve', response_class=HTMLResponse)
def admin_approve_renewal(request: Request, app_id: str, expiry_seconds: int = Form(30)) -> Response:
    def _do(u: dict[str, Any]) -> str:
        res = approve_renewal_noc(u, app_id, expiry_seconds=int(expiry_seconds))
        return f"Renewal approved. New NOC {res['nocNumber']} issued (expires at {res['expiryDate']})."
    return _admin_action(request, _do, section='renewals')


@router.post('/admin/equipment/add', response_class=HTMLResponse)
def admin_officer_add_eq(request: Request, customer_id: str = Form(...), name: str = Form(...), category: str = Form(...), quantity: int = Form(1), installation_date: str = Form(...), expiry_date: str = Form(...), document_note: str = Form(''), replacing_equipment_id: str = Form('')) -> Response:
    rep = (replacing_equipment_id or '').strip() or None
    return _admin_action(request, lambda u: (lambda nid: f'Equipment {nid} added & verified by Investigating Officer.')(register_equipment(u, customer_id=customer_id, name=name, category=category, quantity=int(quantity), installation_date=installation_date, expiry_date=expiry_date, document_note=document_note, replacing_equipment_id=rep, verified=True)), section='customers', customer_id=customer_id)


@router.post('/admin/equipment/{eq_id}/verify', response_class=HTMLResponse)
def admin_verify_eq(request: Request, eq_id: str, verified: int = Form(1), notes: str = Form(''), customer_id: str = Form('')) -> Response:
    return _admin_action(request, lambda u: (verify_equipment(u, eq_id, bool(verified), notes), f'Equipment {eq_id} verification recorded by Investigating Officer.')[1], section='dashboard', customer_id=customer_id)


@router.post('/admin/follow-ups/{fu_id}/submit', response_class=HTMLResponse)
def admin_submit_followup(request: Request, fu_id: int, equipment_used: str = Form(''), equipment_functional: str = Form(''), equipment_expired: str = Form(''), replacement_required: str = Form(''), new_equipment_installed: str = Form(''), violations_exist: str = Form(''), observations: str = Form(''), customer_id: str = Form('')) -> Response:
    return _admin_action(request, lambda u: f"Follow-up #{fu_id} completed. Next follow-up automatically scheduled for {submit_follow_up_report(u, fu_id, equipment_used=bool(equipment_used), equipment_functional=bool(equipment_functional), equipment_expired=bool(equipment_expired), replacement_required=bool(replacement_required), new_equipment_installed=bool(new_equipment_installed), violations_exist=bool(violations_exist), observations=observations)}.", section='follow-ups', customer_id=customer_id)


@router.post('/admin/follow-ups/{fu_id}/review', response_class=HTMLResponse)
def admin_review_followup(request: Request, fu_id: int) -> Response:
    return _admin_action(request, lambda u: (review_follow_up_report(u, fu_id), f'Follow-up #{fu_id} marked reviewed.')[1], section='follow-ups')


@router.post('/admin/violations/create', response_class=HTMLResponse)
def admin_create_violation(request: Request, customer_id: str = Form(...), category: str = Form(...), description: str = Form(...), required_action: str = Form(...), officer_id: str = Form('')) -> Response:
    return _admin_action(request, lambda u: (create_violation(u, customer_id=customer_id, category=category, description=description, required_action=required_action, officer_id=officer_id or None), f'Violation notice issued to {customer_id}.')[1], customer_id=customer_id)


@router.post('/admin/violations/{viol_id}/verify', response_class=HTMLResponse)
def admin_verify_violation(request: Request, viol_id: int, customer_id: str = Form(...), outcome: str = Form(...)) -> Response:
    return _admin_action(request, lambda u: (verify_violation(u, viol_id, outcome), f'Violation #{viol_id} marked {outcome}.')[1], customer_id=customer_id)


@router.post('/admin/penalties/{penalty_id}/pay', response_class=HTMLResponse)
def admin_pay_penalty(request: Request, penalty_id: int) -> Response:
    return _admin_action(request, lambda u: (record_penalty_payment(u, penalty_id), f'Payment recorded for Penalty #{penalty_id}.')[1], section='enforcement')
