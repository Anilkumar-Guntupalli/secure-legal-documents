"""Shared document text extraction utility for Forensic OCR and AI Case Assistant."""

from __future__ import annotations

import re
import shutil
import subprocess
import zlib
from pathlib import Path

_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_TEXT_OP_RE = re.compile(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|\[(.*?)\]\s*TJ", re.DOTALL)
_PDF_ARRAY_STR_RE = re.compile(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)")


def _unescape_pdf_string(text: str) -> str:
    return (
        text.replace(r"\n", "\n")
        .replace(r"\r", "\r")
        .replace(r"\t", "\t")
        .replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
    )


def _extract_pdf_text(raw_bytes: bytes) -> str:
    chunks: list[str] = []
    candidates = [raw_bytes]
    for match in _PDF_STREAM_RE.finditer(raw_bytes):
        stream_data = match.group(1)
        try:
            candidates.append(zlib.decompress(stream_data))
        except zlib.error:
            candidates.append(stream_data)

    for block in candidates:
        decoded = block.decode("latin-1", errors="ignore")
        for op_match in _PDF_TEXT_OP_RE.finditer(decoded):
            single, array_body = op_match.groups()
            if single is not None:
                val = _unescape_pdf_string(single).strip()
                if val:
                    chunks.append(val)
            elif array_body is not None:
                parts = [
                    _unescape_pdf_string(item)
                    for item in _PDF_ARRAY_STR_RE.findall(array_body)
                ]
                joined = "".join(parts).strip()
                if joined:
                    chunks.append(joined)

    return "\n".join(chunks).strip()


def extract_document_text(path: Path, max_bytes: int = 2_000_000) -> tuple[str, str, bytes]:
    """
    Extract readable text from an evidence file without altering the original file.

    Returns ``(extraction_mode, extracted_text, raw_bytes)``.
    """
    if not path.is_file():
        return "FILE_NOT_FOUND", "", b""

    raw_bytes = path.read_bytes()
    sample = raw_bytes[:max_bytes]
    suffix = path.suffix.lower()

    if suffix == ".pdf" or sample.startswith(b"%PDF"):
        pdf_text = _extract_pdf_text(sample)
        if pdf_text:
            return "PDF_TEXT_STREAM", pdf_text, raw_bytes
        return "BINARY_NO_OCR_ENGINE", "", raw_bytes

    if suffix in _IMAGE_EXTENSIONS:
        tesseract_bin = shutil.which("tesseract")
        if tesseract_bin:
            try:
                proc = subprocess.run(
                    [tesseract_bin, str(path), "stdout", "-l", "eng+hin+tam"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return "TESSERACT_OCR", proc.stdout.strip(), raw_bytes
            except Exception:
                pass
        return "BINARY_NO_OCR_ENGINE", "", raw_bytes

    try:
        decoded = sample.decode("utf-8-sig")
    except UnicodeDecodeError:
        decoded = sample.decode("utf-8", errors="ignore")

    if decoded.strip():
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / max(len(decoded), 1) >= 0.75:
            return "DIRECT_TEXT_STREAM", decoded.strip(), raw_bytes

    return "BINARY_NO_OCR_ENGINE", "", raw_bytes
