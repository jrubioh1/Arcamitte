from __future__ import annotations

import io

import pypdf


def make_valid_pdf_bytes(marker: str = "arcamitte-test") -> bytes:
    """Genera un archivo PDF válido de 1 página parseable por pypdf con marca única opcional."""
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=595, height=842)
    writer.add_metadata({"/Subject": marker})
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()
