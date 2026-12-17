import ctypes
from functools import iru_cache
import hashlib
import html
import io 
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from PIL import image

@lru_cache(maxsize=1) 
def _get_cg_cf_libs()-> tuple[Any,Any,Any,Any]|None:
     """Load macOS CoreGraphics & CoreFoundation frameworks via ctypes."""
if sys.platform != 'darwin':
    return None
try:
    cg = ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
    cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
except OSError:
    return None

    class CGRect(ctypes.Structure):
        _fields_ = [('x', ctypes.c_double), ('y', ctypes.c_double), ('w', ctypes.c_double), ('h', ctypes.c_double)]

    class CGAffineTransform(ctypes.Structure):
        _fields_ = [
            ('a', ctypes.c_double), ('b', ctypes.c_double),
            ('c', ctypes.c_double), ('d', ctypes.c_double),
            ('tx', ctypes.c_double), ('ty', ctypes.c_double),
        ]

    cf.CFDataCreate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long]
    cf.CFDataCreate.restype = ctypes.c_void_p
    cf.CFRelease.argtypes = [ctypes.c_void_p]

    cg.CGDataProviderCreateWithCFData.argtypes = [ctypes.c_void_p]
    cg.CGDataProviderCreateWithCFData.restype = ctypes.c_void_p
    cg.CGDataProviderRelease.argtypes = [ctypes.c_void_p]
    cg.CGPDFDocumentCreateWithProvider.argtypes = [ctypes.c_void_p]
    cg.CGPDFDocumentCreateWithProvider.restype = ctypes.c_void_p
    cg.CGPDFDocumentRelease.argtypes = [ctypes.c_void_p]
    cg.CGPDFDocumentIsEncrypted.argtypes = [ctypes.c_void_p]
    cg.CGPDFDocumentIsEncrypted.restype = ctypes.c_bool
    cg.CGPDFDocumentIsUnlocked.argtypes = [ctypes.c_void_p]
    cg.CGPDFDocumentIsUnlocked.restype = ctypes.c_bool
    cg.CGPDFDocumentGetNumberOfPages.argtypes = [ctypes.c_void_p]
    cg.CGPDFDocumentGetNumberOfPages.restype = ctypes.c_size_t
    cg.CGPDFDocumentGetPage.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    cg.CGPDFDocumentGetPage.restype = ctypes.c_void_p
    cg.CGPDFPageGetBoxRect.argtypes = [ctypes.c_void_p, ctypes.c_int]
    cg.CGPDFPageGetBoxRect.restype = CGRect
    cg.CGPDFPageGetRotationAngle.argtypes = [ctypes.c_void_p]
    cg.CGPDFPageGetRotationAngle.restype = ctypes.c_int
    cg.CGPDFPageGetDrawingTransform.argtypes = [ctypes.c_void_p, ctypes.c_int, CGRect, ctypes.c_int, ctypes.c_bool]
    cg.CGPDFPageGetDrawingTransform.restype = CGAffineTransform
    cg.CGColorSpaceCreateDeviceRGB.argtypes = []
    cg.CGColorSpaceCreateDeviceRGB.restype = ctypes.c_void_p
    cg.CGColorSpaceRelease.argtypes = [ctypes.c_void_p]
    cg.CGBitmapContextCreate.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t,
        ctypes.c_size_t, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint32,
    ]
    cg.CGBitmapContextCreate.restype = ctypes.c_void_p
    cg.CGContextRelease.argtypes = [ctypes.c_void_p]
    cg.CGContextSetRGBFillColor.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_double]
    cg.CGContextFillRect.argtypes = [ctypes.c_void_p, CGRect]
    cg.CGContextConcatCTM.argtypes = [ctypes.c_void_p, CGAffineTransform]
    cg.CGContextDrawPDFPage.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    return cg, cf, CGRect, CGAffineTransform

def _render_pdf_pages_coregraphics(raw_bytes:bytes,max_pages:int=30)->tuple[int,list[bytes]]:
    libs=_get_cg_cf_libs()
    if libs is None:
        raise runtimeError("Core graphics renderer is unavailable at this platform.")
        cg,cf,CGRect,_=libs
        cf_data=cf.CFDdataCreate(None,raw_bytes,len(raw_bytes))
        prov=cg.CGDataProviderCreateWithCFData(cf_data)if cf_data else None
        doc=cg.CGPDFDocumentCreateWithProvider(prov)if prov else None
        
def _render_pdf_pages_coregraphics(raw_bytes: bytes, max_pages: int = 30) -> tuple[int, list[bytes]]:
    libs = _get_cg_cf_libs()
    if libs is None:
        raise RuntimeError('CoreGraphics PDF renderer unavailable on this platform.')
    cg, cf, CGRect, _ = libs
    cf_data = cf.CFDataCreate(None, raw_bytes, len(raw_bytes))
    prov = cg.CGDataProviderCreateWithCFData(cf_data) if cf_data else None
    doc = cg.CGPDFDocumentCreateWithProvider(prov) if prov else None
    try:
        if not doc:
            raise ValueError('The PDF file appears invalid or corrupted.')
        if cg.CGPDFDocumentIsEncrypted(doc) and not cg.CGPDFDocumentIsUnlocked(doc):
            raise ValueError('Password-protected PDF files cannot be previewed inline.')
        total = int(cg.CGPDFDocumentGetNumberOfPages(doc))
        if total <= 0:
            raise ValueError('The PDF document contains no renderable pages.')

        pages: list[bytes] = []
        cs = cg.CGColorSpaceCreateDeviceRGB()
        try:
            for idx in range(1, min(total, max_pages) + 1):
                page = cg.CGPDFDocumentGetPage(doc, idx)
                if not page:
                    continue
                box_kind = 1  # kCGPDFCropBox
                box = cg.CGPDFPageGetBoxRect(page, box_kind)
                if box.w <= 0 or box.h <= 0:
                    box_kind = 0  # kCGPDFMediaBox
                    box = cg.CGPDFPageGetBoxRect(page, box_kind)
                if box.w <= 0 or box.h <= 0:
                    continue
                rot = cg.CGPDFPageGetRotationAngle(page)
                pw, ph = (box.h, box.w) if (rot % 180 != 0) else (box.w, box.h)
                scale = min(1.8, 1200.0 / max(1.0, pw))
                w = max(1, int(round(pw * scale)))
                h = max(1, int(round(ph * scale)))
                buf = ctypes.create_string_buffer(w * h * 4)
                ctx = cg.CGBitmapContextCreate(buf, w, h, 8, w * 4, cs, 1)
                if not ctx:
                    raise ValueError('Could not allocate graphics context for PDF page.')
                try:
                    cg.CGContextSetRGBFillColor(ctx, 1.0, 1.0, 1.0, 1.0)
                    cg.CGContextFillRect(ctx, CGRect(0, 0, w, h))
                    xf = cg.CGPDFPageGetDrawingTransform(page, box_kind, CGRect(0, 0, w, h), 0, True)
                    cg.CGContextConcatCTM(ctx, xf)
                    cg.CGContextDrawPDFPage(ctx, page)
                finally:
                    cg.CGContextRelease(ctx)
                img = Image.frombuffer('RGBA', (w, h), buf.raw, 'raw', 'RGBA', 0, 1).convert('RGB')
                out = io.BytesIO()
                img.save(out, format='PNG', optimize=True)
                pages.append(out.getvalue())
        finally:
            if cs:
                cg.CGColorSpaceRelease(cs)
        if not pages:
            raise ValueError('Could not render any pages from this PDF.')
        return total, pages
    finally:
        if doc:
            cg.CGPDFDocumentRelease(doc)
        if prov:
            cg.CGDataProviderRelease(prov)
        if cf_data:
            cf.CFRelease(cf_data)

def _render_pdf_with_sips_fallback(raw_bytes:bytes) ->tuple[int,list[bytes]]:
    with tempfile.TemporaryDirectory() as tmpdir:
        in_path=Path(tmpdir)/'input.pdf'
        out_path=Path(tmpdir)/'page1.png'
        in_path.write_bytes(raw_bytes)
        proc=subprocesses.run(
            ['/usr/bin/sips','-s','format','png',str(in_path),'--out',str(out_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False
        )
        if proc.returncode!=0 or not out_path.exists():
            raise ValueError("Unable to render pdf on this device")
            return 1,[out_path.read_bytes()]
_PDF_RENDER_CACHE: dict[str, tuple[int, list[bytes]]] = {}


def render_pdf_pages(raw_bytes: bytes, max_pages: int = 30) -> tuple[int, list[bytes]]:
    """Render PDF bytes into cached PNG page images using macOS CoreGraphics."""
    if not raw_bytes or raw_bytes[:4] != b'%PDF':
        raise ValueError('Invalid PDF signature; cannot render preview.')
    digest = hashlib.sha256(raw_bytes).hexdigest()
    cached = _PDF_RENDER_CACHE.get(digest)
    if cached is not None:
        return cached
    try:
        res = _render_pdf_pages_coregraphics(raw_bytes, max_pages=max_pages)
    except ValueError:
        raise
    except Exception:
        res = _render_pdf_with_sips_fallback(raw_bytes)
    if len(_PDF_RENDER_CACHE) >= 32:
        _PDF_RENDER_CACHE.pop(next(iter(_PDF_RENDER_CACHE)))
    _PDF_RENDER_CACHE[digest] = res
    return res


def status_tone(status: str | None) -> tuple[str, str]:
    lower = (status or 'Unknown').strip().lower()
    if any(k in lower for k in (
        'unsuccessful', 'rejected', 'expired', 'overdue', 'damaged',
        'fail', 'escalated', 'non-compliant', 'deficient', 'revoked', 'missing', 'correction',
    )):
        return '#991B1B', '#FEE2E2'
    if any(k in lower for k in (
        'pending', 'uploaded', 'expiring', 'used', 'replacement',
        'attention', 'notice', 'assessed', 'investigation', 'legal',
        'under document verification', 'under review', 'submitted',
        'in progress', 'additional info', 'additional evidence',
    )):
        return '#92400E', '#FEF3C7'
    if (
        'approved' in lower
        or 'noc issued' in lower
        or 'documents verified' in lower
        or 'physical inspection completed' in lower
        or 'successful' in lower
        or lower in ('active', 'functional', 'completed', 'verified', 'installed', 'resolved', 'paid', 'pass', 'compliant')
    ):
        return '#166534', '#DCFCE7'
    return '#1E3A5F', '#E2E8F0'


def status_badge_html(status: str | None, label_override: str | None = None) -> str:
    raw = str(label_override or status or 'Unknown')
    color, bg = status_tone(status)
    return f'<span class="gov-pill" style="color:{color};background:{bg};">● {html.escape(raw)}</span>'


def document_status_label(status: str | None) -> str:
    mapping = {
        'Uploaded': 'Pending Review',
        'Verified': 'Verified',
        'Deficient': 'Rejected / Deficient',
    }
    return mapping.get(str(status or 'Uploaded'), str(status or 'Pending Review'))


def format_file_size(num_bytes: int | None) -> str:
    size = max(0, int(num_bytes or 0))
    if size < 1024:
        return f'{size} B'
    if size < 1024 * 1024:
        return f'{size / 1024:.1f} KB'
    return f'{size / (1024 * 1024):.2f} MB'


def format_file_type(mime_type: str | None, file_name: str | None) -> str:
    mime = (mime_type or '').lower()
    name = (file_name or '').lower()
    if 'pdf' in mime or name.endswith('.pdf'):
        return 'PDF'
    if 'png' in mime or name.endswith('.png'):
        return 'PNG'
    if 'jpeg' in mime or 'jpg' in mime or name.endswith(('.jpg', '.jpeg')):
        return 'JPEG'
    if 'mp4' in mime or name.endswith(('.mp4', '.m4v')):
        return 'MP4'
    if 'quicktime' in mime or name.endswith('.mov'):
        return 'MOV'
    if 'webm' in mime or name.endswith('.webm'):
        return 'WEBM'
    if 'avi' in mime or name.endswith('.avi'):
        return 'AVI'
    if '.' in name:
        return name.rsplit('.', 1)[-1].upper()
    return 'FILE'


def generate_noc_certificate_html(noc: dict[str, Any], customer_name: str) -> str:
    """Build official printable HTML Fire NOC certificate."""
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Fire NOC {html.escape(str(noc.get('noc_number', '')))}</title>
<style>body{{font-family:sans-serif;max-width:760px;margin:40px auto;padding:32px;border:2px solid #102A43;color:#102A43}}
h1{{font-size:20px;margin:0 0 6px}} .sub{{color:#486581;font-size:13px;margin-bottom:24px}}
table{{width:100%;border-collapse:collapse;margin-top:16px}} td{{padding:8px 10px;border:1px solid #CBD5E1;font-size:13px}}
td.k{{background:#F4F6F8;font-weight:600;width:36%}} .foot{{margin-top:28px;font-size:12px;color:#486581}}</style></head>
<body>
<h1>FIRE SAFETY NO OBJECTION CERTIFICATE (NOC)</h1>
<div class="sub">Department of Fire &amp; Emergency Safety Compliance</div>
<table>
<tr><td class="k">NOC Number</td><td>{html.escape(str(noc.get('noc_number', '')))}</td></tr>
<tr><td class="k">Permanent Customer ID</td><td>{html.escape(str(noc.get('customer_id', '')))}</td></tr>
<tr><td class="k">Applicant / Holder</td><td>{html.escape(str(customer_name or ''))}</td></tr>
<tr><td class="k">Establishment</td><td>{html.escape(str(noc.get('establishment_name', '') or ''))}</td></tr>
<tr><td class="k">Premises Address</td><td>{html.escape(str(noc.get('establishment_address', '') or ''))}</td></tr>
<tr><td class="k">Building Classification</td><td>{html.escape(str(noc.get('building_type', '') or ''))}</td></tr>
<tr><td class="k">Application Reference</td><td>{html.escape(str(noc.get('application_id', '')))}</td></tr>
<tr><td class="k">Issue Date</td><td>{html.escape(str(noc.get('issue_date', '')))}</td></tr>
<tr><td class="k">Validity Period</td><td>{html.escape(str(noc.get('validity_months', '')))} Months</td></tr>
<tr><td class="k">Expiry Date</td><td>{html.escape(str(noc.get('expiry_date', '')))}</td></tr>
<tr><td class="k">Current Status</td><td>{html.escape(str(noc.get('status', '')))}</td></tr>
</table>
<p class="foot">This certificate is subject to mandatory six-month safety follow-up inspections and continuous maintenance of installed fire protection systems.</p>
</body></html>"""           
