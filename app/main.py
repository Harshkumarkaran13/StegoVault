"""Local API and optional Render demo for StegoVault."""

from __future__ import annotations

import base64
import os
from asyncio import Semaphore
from pathlib import Path
from time import monotonic
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool

from app import __version__
from app.steganography.dct import StegoError, capacity
from app.vault import VaultError, create_vault, recover_vault


ROOT = Path(__file__).resolve().parent
MAX_IMAGE_BYTES = 20 * 1024 * 1024
MAX_PAYLOAD_BYTES = 1024 * 1024
MAX_SHARE_FILES = 5
MAX_SHARE_BYTES = 4096
PUBLIC_DEMO = os.environ.get("STEGOVAULT_DEPLOYMENT") == "public_demo"
MAX_REQUEST_BYTES = MAX_IMAGE_BYTES + MAX_PAYLOAD_BYTES + 1024 * 1024
RATE_WINDOW_SECONDS = 60
RATE_LIMIT = 12
_rate_buckets: dict[str, list[float]] = {}
_processing = Semaphore(1)

app = FastAPI(
    title="StegoVault",
    version=__version__,
    description=(
        "Image-steganography prototype using AES-256-GCM, threshold recovery shares, "
        "Arnold-grid permutation, and DCT quantization embedding."
    ),
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)


@app.middleware("http")
async def local_security_headers(request, call_next):
    if PUBLIC_DEMO and request.method == "POST" and request.url.path in {
        "/api/capacity",
        "/api/encode",
        "/api/recover",
    }:
        raw_length = request.headers.get("content-length")
        if raw_length:
            try:
                if int(raw_length) > MAX_REQUEST_BYTES:
                    return JSONResponse(status_code=413, content={"detail": "Request is too large."})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid request length."})

        client_ip = request.client.host if request.client else "unknown"
        now = monotonic()
        cutoff = now - RATE_WINDOW_SECONDS
        if len(_rate_buckets) >= 2048 and client_ip not in _rate_buckets:
            for old_ip, timestamps in tuple(_rate_buckets.items()):
                if not timestamps or timestamps[-1] <= cutoff:
                    _rate_buckets.pop(old_ip, None)
            if len(_rate_buckets) >= 2048:
                return JSONResponse(status_code=503, content={"detail": "The demo is temporarily busy."})
        timestamps = [stamp for stamp in _rate_buckets.get(client_ip, []) if stamp > cutoff]
        if len(timestamps) >= RATE_LIMIT:
            retry_after = max(1, int(RATE_WINDOW_SECONDS - (now - timestamps[0])))
            response = JSONResponse(status_code=429, content={"detail": "Too many requests. Wait a minute and try again."})
            response.headers["Retry-After"] = str(retry_after)
            return response
        timestamps.append(now)
        _rate_buckets[client_ip] = timestamps

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' blob: data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    return response


@app.get("/api/health")
def health() -> dict[str, str | bool]:
    return {"status": "ok", "product": "StegoVault", "version": __version__, "storage": "request_scoped"}


@app.get("/api/config")
def public_config() -> dict[str, str | bool]:
    return {"deployment": "public_demo" if PUBLIC_DEMO else "local", "payload_warning": PUBLIC_DEMO}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(ROOT / "static" / "index.html", media_type="text/html; charset=utf-8")


@app.get("/api/docs")
def api_reference() -> FileResponse:
    return FileResponse(ROOT / "static" / "api.html", media_type="text/html; charset=utf-8")


@app.get("/assets/{filename}")
def asset(filename: str) -> FileResponse:
    if filename not in {"app.js", "styles.css"}:
        raise HTTPException(status_code=404, detail="Asset not found.")
    path = ROOT / "static" / filename
    content_type = "text/javascript; charset=utf-8" if filename.endswith(".js") else "text/css; charset=utf-8"
    return FileResponse(path, media_type=content_type)


async def _read_bounded(upload: UploadFile, maximum: int, label: str) -> bytes:
    try:
        data = await upload.read(maximum + 1)
    finally:
        await upload.close()
    if len(data) > maximum:
        raise HTTPException(status_code=413, detail=f"{label} exceeds the {maximum:,}-byte limit.")
    return data


@app.post("/api/capacity")
async def image_capacity(image: Annotated[UploadFile, File(...)]) -> dict[str, int | float]:
    image_bytes = await _read_bounded(image, MAX_IMAGE_BYTES, "Cover image")
    try:
        async with _processing:
            return await run_in_threadpool(capacity, image_bytes)
    except StegoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/encode")
async def encode(
    image: Annotated[UploadFile, File(...)],
    payload_text: Annotated[str, Form()] = "",
    payload_file: Annotated[UploadFile | None, File()] = None,
    threshold: Annotated[int, Form(ge=2, le=5)] = 2,
    total_shares: Annotated[int, Form(ge=2, le=5)] = 3,
    arnold_iterations: Annotated[int, Form(ge=1, le=32)] = 7,
) -> dict[str, object]:
    if threshold > total_shares:
        raise HTTPException(status_code=400, detail="The recovery threshold cannot exceed the number of shares.")
    if payload_file is not None and payload_text.strip():
        raise HTTPException(status_code=400, detail="Use a text message or a file, not both.")
    image_bytes = await _read_bounded(image, MAX_IMAGE_BYTES, "Cover image")
    if payload_file is None:
        content = payload_text.encode("utf-8")
        if len(content) > MAX_PAYLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"Text payload exceeds the {MAX_PAYLOAD_BYTES:,}-byte limit.")
        kind = "text"
        filename = "message.txt"
        mime_type = "text/plain; charset=utf-8"
    else:
        content = await _read_bounded(payload_file, MAX_PAYLOAD_BYTES, "Payload file")
        kind = "file"
        filename = payload_file.filename or "payload.bin"
        mime_type = payload_file.content_type or "application/octet-stream"
    if not content:
        raise HTTPException(status_code=400, detail="Choose a non-empty text message or file.")
    try:
        async with _processing:
            stego, shares, stats = await run_in_threadpool(
                create_vault,
                image_bytes,
                content,
                kind=kind,
                filename=filename,
                mime_type=mime_type,
                threshold=threshold,
                total_shares=total_shares,
                arnold_iterations=arnold_iterations,
            )
    except VaultError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "carrier_filename": "stegovault-carrier.png",
        "carrier_png_base64": base64.b64encode(stego).decode("ascii"),
        "shares": shares,
        "threshold": threshold,
        "total_shares": total_shares,
        "stats": stats,
        "notice": "Save the carrier and keep each recovery share with a separate trusted holder.",
    }


@app.post("/api/recover")
async def recover(
    image: Annotated[UploadFile, File(...)],
    shares: Annotated[list[UploadFile], File(...)],
) -> dict[str, object]:
    if not 2 <= len(shares) <= MAX_SHARE_FILES:
        raise HTTPException(status_code=400, detail=f"Upload 2 to {MAX_SHARE_FILES} recovery-share files.")
    image_bytes = await _read_bounded(image, MAX_IMAGE_BYTES, "Carrier image")
    share_bytes = [await _read_bounded(item, MAX_SHARE_BYTES, "Recovery share") for item in shares]
    try:
        async with _processing:
            payload = await run_in_threadpool(recover_vault, image_bytes, share_bytes)
    except VaultError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "kind": payload["kind"],
        "filename": payload["filename"],
        "mime_type": payload["mime_type"],
        "content_base64": base64.b64encode(payload["content"]).decode("ascii"),
        "content_bytes": len(payload["content"]),
    }
