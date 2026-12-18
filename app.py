import asyncio
from contextlib import asynccontextmanager, suppress
import os
import sys
from pathlib import Path
from typing import Any, AsyncIterator

APP_ROOT = Path(__file__).resolve().parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles

from backend.compliance_engine import run_compliance_sweep
from backend.db import init_database
from frontend.web.admin_routes import router as admin_router
from frontend.web.auth_routes import router as auth_router
from frontend.web.customer_routes import router as customer_router
from frontend.web.media_routes import router as media_router
from frontend.web.tools_routes import (
    ensure_tools_schema,
    router as tools_router,
    sync_all_sidecar_data,
)


async def _periodic_compliance_loop() -> None:
    while True:
        await asyncio.sleep(6 * 60 * 60)
        try:
            await asyncio.to_thread(sync_all_sidecar_data, None, run_sweep=True)
        except Exception:
            pass


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_database()
    ensure_tools_schema()
    run_compliance_sweep(None)
    sync_all_sidecar_data(None, run_sweep=False)
    task = asyncio.create_task(_periodic_compliance_loop())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title='National Fire Safety & NOC Lifecycle Management Platform',
    lifespan=_lifespan,
)


@app.middleware('http')
async def _sync_excel_on_mutation(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    if (
        request.method == 'POST'
        and response.status_code < 400
        and not request.url.path.startswith('/admin/tools/')
        and (request.url.path.startswith('/customer/') or request.url.path.startswith('/admin/'))
    ):
        try:
            await asyncio.to_thread(
                sync_all_sidecar_data,
                None,
                run_sweep=(request.url.path == '/admin/compliance-sweep'),
            )
        except Exception:
            pass
    return response


STATIC_DIR = APP_ROOT / 'frontend' / 'static'
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount('/static', StaticFiles(directory=str(STATIC_DIR)), name='static')

app.include_router(auth_router)
app.include_router(customer_router)
app.include_router(admin_router)
app.include_router(media_router)
app.include_router(tools_router)


if __name__ == '__main__':
    import uvicorn

    port = int(os.environ.get('PORT', '8501'))
    uvicorn.run('app:app', host='0.0.0.0', port=port, reload=False)
