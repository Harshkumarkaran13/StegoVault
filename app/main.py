"""Loopback-only API and web application for StegoVault."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from app import __version__
from app.steganography.dct import StegoError, capacity
from app.vault import VaultError, create_vault, recover_vault


ROOT = Path(__file__).resolve().parent
MAX_IMAGE_BYTES = 20 * 1024 * 1024
MAX_PAYLOAD_BYTES = 1024 * 1024
MAX_SHARE_FILES = 5
MAX_SHARE_BYTES = 4096

app = FastAPI(
    title="StegoVault",
    version=__version__,
    description=(
        "Local image-steganography prototype using AES-256-GCM, threshold recovery shares, "
        "Arnold-grid permutation, and DCT quantization embedding."
    ),
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)


@app.middleware("http")
async def local_security_headers(request, call_next):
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
