import html
from typing import Any

_DANGER_KEYS = (
    'unsuccessful', 'rejected', 'expired', 'overdue', 'damaged', 'fail',
    'escalated', 'non-compliant', 'deficient', 'revoked', 'missing', 'correction',
)
_WARN_KEYS = (
    'pending', 'uploaded', 'expiring', 'used', 'replacement', 'attention',
    'notice', 'assessed', 'investigation', 'legal', 'under document verification',
    'under review', 'submitted', 'in progress', 'additional info', 'additional evidence',
)
_OK_EXACT = frozenset({
    'active', 'functional', 'completed', 'verified', 'installed', 'resolved', 'paid', 'pass', 'compliant',
})
_VIDEO_EXT_TYPES = {'.mp4': 'MP4', '.m4v': 'MP4', '.mov': 'MOV', '.webm': 'WEBM', '.avi': 'AVI'}


def status_tone(status: str | None) -> tuple[str, str]:
    lower = (status or 'Unknown').strip().lower()
    if any(k in lower for k in _DANGER_KEYS):
        return '#991B1B', '#FEE2E2'
    if any(k in lower for k in _WARN_KEYS):
        return '#92400E', '#FEF3C7'
    if lower in _OK_EXACT or any(
        k in lower for k in ('approved', 'noc issued', 'documents verified', 'physical inspection completed', 'successful')
    ):
        return '#166534', '#DCFCE7'
    return '#1E3A5F', '#E2E8F0'


def status_badge_html(status: str | None, label_override: str | None = None) -> str:
    raw = str(label_override or status or 'Unknown')
    color, bg = status_tone(status)
    return f'<span class="gov-pill" style="color:{color};background:{bg};">● {html.escape(raw)}</span>'


def document_status_label(status: str | None) -> str:
    return {'Uploaded': 'Pending Review', 'Verified': 'Verified', 'Deficient': 'Rejected / Deficient'}.get(
        str(status or 'Uploaded'), str(status or 'Pending Review')
    )


def format_file_size(num_bytes: int | None) -> str:
    size = max(0, int(num_bytes or 0))
    if size < 1024:
        return f'{size} B'
    if size < 1024 * 1024:
        return f'{size / 1024:.1f} KB'
    return f'{size / (1024 * 1024):.2f} MB'


def format_file_type(mime_type: str | None, file_name: str | None) -> str:
    mime, name = (mime_type or '').lower(), (file_name or '').lower()
    if 'pdf' in mime or name.endswith('.pdf'):
        return 'PDF'
    if 'png' in mime or name.endswith('.png'):
        return 'PNG'
    if 'jpeg' in mime or 'jpg' in mime or name.endswith(('.jpg', '.jpeg')):
        return 'JPEG'
    for key, label in (('mp4', 'MP4'), ('quicktime', 'MOV'), ('webm', 'WEBM'), ('avi', 'AVI')):
        if key in mime:
            return label
    for ext, label in _VIDEO_EXT_TYPES.items():
        if name.endswith(ext):
            return label
    return name.rsplit('.', 1)[-1].upper() if '.' in name else 'FILE'


def generate_noc_certificate_html(noc: dict[str, Any], customer_name: str) -> str:
    """Build official printable HTML Fire NOC certificate."""
    esc = lambda k: html.escape(str(noc.get(k, '') or ''))
    rows = [
        ('NOC Number', esc('noc_number')),
        ('Permanent Customer ID', esc('customer_id')),
        ('Applicant / Holder', html.escape(str(customer_name or ''))),
        ('Establishment', esc('establishment_name')),
        ('Premises Address', esc('establishment_address')),
        ('Building Classification', esc('building_type')),
        ('Application Reference', esc('application_id')),
        ('Issue Date', esc('issue_date')),
        ('Validity Period', f"{esc('validity_months')} Months"),
        ('Expiry Date', esc('expiry_date')),
        ('Current Status', esc('status')),
    ]
    tr_html = ''.join(f'<tr><td class="k">{k}</td><td>{v}</td></tr>' for k, v in rows)
    return (
        '<!doctype html><html><head><meta charset="utf-8">'
        f"<title>Fire NOC {esc('noc_number')}</title>"
        '<style>body{font-family:sans-serif;max-width:760px;margin:40px auto;padding:32px;border:2px solid #102A43;color:#102A43}'
        'h1{font-size:20px;margin:0 0 6px}.sub{color:#486581;font-size:13px;margin-bottom:24px}'
        'table{width:100%;border-collapse:collapse;margin-top:16px}td{padding:8px 10px;border:1px solid #CBD5E1;font-size:13px}'
        'td.k{background:#F4F6F8;font-weight:600;width:36%}.foot{margin-top:28px;font-size:12px;color:#486581}</style></head>'
        '<body><h1>FIRE SAFETY NO OBJECTION CERTIFICATE (NOC)</h1>'
        '<div class="sub">Department of Fire &amp; Emergency Safety Compliance</div>'
        f'<table>{tr_html}</table>'
        '<p class="foot">This certificate is subject to mandatory six-month safety follow-up inspections and continuous maintenance of installed fire protection systems.</p>'
        '</body></html>'
    )
