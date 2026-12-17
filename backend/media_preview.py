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




