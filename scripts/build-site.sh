#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds static portal (site/) + zero-duplication mdBook docs (docs/) into .site-dist/
# with deterministic asset cache-busting hashes, themed SVG variants, and DOM/link verification.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_DIR="${REPO_ROOT}/.site-dist"
SITE_BASE_PATH="${SITE_BASE_PATH:-/ibitus-os}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [--out DIR] [--base-path PATH]

Assembles site/ and compiles docs/ via mdbook into DIR (default: .site-dist).
SITE_BASE_PATH defaults to /ibitus-os (pass --base-path / for root deployments).
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --out)
            if [ "$#" -lt 2 ]; then
                echo "ERROR: --out requires a directory argument" >&2
                exit 2
            fi
            OUT_DIR="$2"
            shift 2
            ;;
        --base-path)
            if [ "$#" -lt 2 ]; then
                echo "ERROR: --base-path requires a path argument" >&2
                exit 2
            fi
            SITE_BASE_PATH="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Normalize SITE_BASE_PATH: "" or "/" -> ""; otherwise "/foo" (no trailing slash).
if [ -z "${SITE_BASE_PATH}" ] || [ "${SITE_BASE_PATH}" = "/" ]; then
    SITE_BASE_PATH=""
else
    SITE_BASE_PATH="/${SITE_BASE_PATH#/}"
    SITE_BASE_PATH="${SITE_BASE_PATH%/}"
fi

for req in mdbook python3; do
    if ! command -v "${req}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${req}' not found on PATH" >&2
        exit 1
    fi
done

SITE_DIR="${REPO_ROOT}/site"
MDBOOK_DIR="${SITE_DIR}/mdbook"
if [ ! -f "${MDBOOK_DIR}/book.toml" ]; then
    echo "ERROR: missing mdBook config at ${MDBOOK_DIR}/book.toml" >&2
    exit 1
fi

# Fail closed before `rm -rf`: validate OUT_DIR lives strictly inside REPO_ROOT or TMPDIR.
if ! python3 - "${OUT_DIR}" "${REPO_ROOT}" <<'PY'
import os, sys

raw_out, repo_root = sys.argv[1:3]
if not raw_out or not raw_out.strip():
    raise SystemExit("ERROR: --out directory must not be empty")
if ".." in raw_out.replace("\\", "/").split("/"):
    raise SystemExit(f"ERROR: refusing --out path containing '..': {raw_out}")
if os.path.islink(raw_out):
    raise SystemExit(f"ERROR: refusing symlink --out target: {raw_out}")

real_repo = os.path.realpath(repo_root)
real_out = os.path.realpath(os.path.abspath(raw_out))
home = os.path.realpath(os.path.expanduser("~"))
tmp_roots = [os.path.realpath("/tmp")]
if os.environ.get("TMPDIR"):
    tmp_roots.append(os.path.realpath(os.environ["TMPDIR"]))

if real_out in ("/", home, real_repo):
    raise SystemExit(f"ERROR: refusing dangerous --out directory: {raw_out}")

in_repo = real_out.startswith(real_repo + os.sep)
in_tmp = any(real_out != t and real_out.startswith(t + os.sep) for t in tmp_roots)
if not (in_repo or in_tmp):
    raise SystemExit(
        f"ERROR: --out must resolve strictly under {real_repo}/ or /tmp/: {raw_out}"
    )
PY
then
    exit 2
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

for f in .nojekyll index.html 404.html; do
    cp -f "${SITE_DIR}/${f}" "${OUT_DIR}/${f}"
done

for dir in styles scripts assets .well-known; do
    if [ -d "${SITE_DIR}/${dir}" ]; then
        cp -R "${SITE_DIR}/${dir}" "${OUT_DIR}/${dir}"
    fi
done

DOCS_OUT="${OUT_DIR}/docs"
MDBOOK_OUTPUT__HTML__SITE_URL="${SITE_BASE_PATH}/docs/" mdbook build "${MDBOOK_DIR}" -d "${DOCS_OUT}"

python3 - "${SITE_DIR}" "${MDBOOK_DIR}" "${OUT_DIR}" "${DOCS_OUT}" "${REPO_ROOT}/docs" "${SITE_BASE_PATH}" <<'PY'
import base64
import hashlib
import html
import os
import re
import shutil
import struct
import sys
import zlib
from html.parser import HTMLParser
from urllib.parse import unquote

site_dir, mdbook_dir, out_dir, docs_out, raw_docs_dir, base_path = sys.argv[1:7]


def short_hash(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:12]


css_hash = short_hash(os.path.join(site_dir, "styles/main.css"))
js_hash = short_hash(os.path.join(site_dir, "scripts/main.js"))
theme_init_hash = short_hash(os.path.join(site_dir, "scripts/theme-init.js"))
book_css_hash = short_hash(os.path.join(mdbook_dir, "theme/ibitus-book.css"))
book_js_hash = short_hash(os.path.join(mdbook_dir, "theme/ibitus-book.js"))

replacements_index = [
    ('./styles/main.css"', f'./styles/main.css?v={css_hash}"'),
    ('./scripts/main.js"', f'./scripts/main.js?v={js_hash}"'),
    ('./scripts/theme-init.js"', f'./scripts/theme-init.js?v={theme_init_hash}"'),
]

base_prefix = f"{base_path}/" if base_path else "/"
replacements_404 = [
    ('./styles/main.css"', f'{base_prefix}styles/main.css?v={css_hash}"'),
    ('./scripts/main.js"', f'{base_prefix}scripts/main.js?v={js_hash}"'),
    ('./scripts/theme-init.js"', f'{base_prefix}scripts/theme-init.js?v={theme_init_hash}"'),
    ('./assets/favicon.svg"', f'{base_prefix}assets/favicon.svg"'),
    ('href="./"', f'href="{base_prefix}"'),
    ('href="./docs/"', f'href="{base_prefix}docs/"'),
]

for name, replacements in (("index.html", replacements_index), ("404.html", replacements_404)):
    target = os.path.join(out_dir, name)
    with open(target, "r", encoding="utf-8") as fh:
        text = fh.read()
    for src, dst in replacements:
        text = text.replace(src, dst)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(text)

# Generate explicit .light.svg and .dark.svg siblings for mdBook diagrams so Coal/Light toggle applies live.
docs_assets_dir = os.path.join(docs_out, "assets")
media_dark_re = re.compile(r"@media\s*\(\s*prefers-color-scheme:\s*dark\s*\)\s*\{")


def split_dark_media(svg_text: str) -> tuple[str, str]:
    m = media_dark_re.search(svg_text)
    if not m:
        return svg_text, svg_text
    start = m.start()
    brace_open = m.end() - 1
    depth = 0
    pos = brace_open
    while pos < len(svg_text):
        ch = svg_text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                inner = svg_text[brace_open + 1 : pos]
                light_svg = svg_text[:start] + svg_text[pos + 1 :]
                dark_svg = svg_text[:start] + inner + svg_text[pos + 1 :]
                return light_svg, dark_svg
        pos += 1
    return svg_text, svg_text


svg_dims: dict[str, tuple[str, str]] = {}
if os.path.isdir(docs_assets_dir):
    for fn in sorted(os.listdir(docs_assets_dir)):
        if not fn.endswith(".svg") or fn.endswith((".light.svg", ".dark.svg")):
            continue
        svg_file_path = os.path.join(docs_assets_dir, fn)
        with open(svg_file_path, "r", encoding="utf-8") as fh:
            raw_svg = fh.read()
        m_w = re.search(r'<svg[^>]*\bwidth="(\d+)"', raw_svg)
        m_h = re.search(r'<svg[^>]*\bheight="(\d+)"', raw_svg)
        if m_w and m_h:
            dims = (m_w.group(1), m_h.group(1))
            svg_dims[fn] = dims
            stem_k = fn[:-4]
            svg_dims[f"{stem_k}.light.svg"] = dims
            svg_dims[f"{stem_k}.dark.svg"] = dims
        light_text, dark_text = split_dark_media(raw_svg)
        stem = fn[:-4]
        with open(os.path.join(docs_assets_dir, f"{stem}.light.svg"), "w", encoding="utf-8") as fh:
            fh.write(light_text)
        with open(os.path.join(docs_assets_dir, f"{stem}.dark.svg"), "w", encoding="utf-8") as fh:
            fh.write(dark_text)


# Generate deterministic 1200x630 assets/og-card.png at build time (zero binary PNG committed in git).
def generate_og_card_png(dest_path: str) -> None:
    W, H = 1200, 630
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    # Palette: RGB tuples matching site/styles/main.css
    BG = (0xF4, 0xF3, 0xEF)
    SURF = (0xFC, 0xFB, 0xF8)
    BAND = (0xE8, 0xE6, 0xDF)
    INK = (0x14, 0x18, 0x1F)
    RULE = (0xC8, 0xC6, 0xBD)
    STRONG = (0x18, 0x20, 0x2C)
    ACCENT = (0x0D, 0x5C, 0x75)
    ACCENT_TINT = (0xDF, 0xF1, 0xF7)
    SIGNAL = (0xA6, 0x3A, 0x14)
    SIGNAL_TINT = (0xF8, 0xE5, 0xDC)
    MUTED = (0x3F, 0x49, 0x56)

    # Compact 5x7 uppercase bitmap font for clean crisp raster text without external libs.
    FONT = {
        "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
        "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
        "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
        "D": ["11100", "10010", "10001", "10001", "10001", "10010", "11100"],
        "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
        "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
        "G": ["01110", "10001", "10000", "10111", "10001", "10001", "01110"],
        "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
        "I": ["11111", "00100", "00100", "00100", "00100", "00100", "11111"],
        "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
        "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
        "N": ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
        "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
        "P": ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
        "Q": ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
        "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
        "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
        "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
        "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
        "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
        "W": ["10001", "10001", "10001", "10101", "10101", "11011", "10001"],
        "X": ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
        "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
        "Z": ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
        "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
        "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
        "2": ["01110", "10001", "00001", "00110", "01000", "10000", "11111"],
        "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
        "6": ["01110", "10000", "10000", "11110", "10001", "10001", "01110"],
        "9": ["01110", "10001", "10001", "01111", "00001", "00001", "01110"],
        "-": ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
        "+": ["00000", "00100", "00100", "11111", "00100", "00100", "00000"],
        ".": ["00000", "00000", "00000", "00000", "00000", "01100", "01100"],
        ",": ["00000", "00000", "00000", "00000", "00100", "00100", "01000"],
        "/": ["00001", "00010", "00010", "00100", "01000", "01000", "10000"],
        " ": ["00000", "00000", "00000", "00000", "00000", "00000", "00000"],
        ":": ["00000", "01100", "01100", "00000", "01100", "01100", "00000"],
    }

    canvas = bytearray(BG * (W * H))

    def fill_rect(x0: int, y0: int, x1: int, y1: int, col: tuple[int, int, int]) -> None:
        r, g, b = col
        row_bytes = bytes((r, g, b)) * max(0, x1 - x0)
        for y in range(max(0, y0), min(H, y1)):
            off = (y * W + max(0, x0)) * 3
            canvas[off : off + len(row_bytes)] = row_bytes

    def stroke_rect(x0: int, y0: int, x1: int, y1: int, t: int, col: tuple[int, int, int]) -> None:
        fill_rect(x0, y0, x1, y0 + t, col)
        fill_rect(x0, y1 - t, x1, y1, col)
        fill_rect(x0, y0, x0 + t, y1, col)
        fill_rect(x1 - t, y0, x1, y1, col)

    def draw_text(x: int, y: int, txt: str, scale: int, col: tuple[int, int, int]) -> None:
        cx = x
        for ch in txt.upper():
            glyph = FONT.get(ch, FONT[" "])
            for gy, grow in enumerate(glyph):
                for gx, bit in enumerate(grow):
                    if bit == "1":
                        fill_rect(cx + gx * scale, y + gy * scale, cx + (gx + 1) * scale, y + (gy + 1) * scale, col)
            cx += 6 * scale

    # Outer bezel & header band
    fill_rect(36, 36, 1164, 594, SURF)
    stroke_rect(36, 36, 1164, 594, 2, STRONG)
    fill_rect(38, 38, 1162, 106, BAND)
    fill_rect(38, 106, 1162, 108, RULE)

    # Brand mark & title
    fill_rect(64, 54, 98, 88, ACCENT)
    stroke_rect(71, 61, 91, 81, 3, SURF)
    fill_rect(80, 61, 82, 81, SURF)
    draw_text(116, 59, "IBITUSOS", 4, INK)
    fill_rect(930, 56, 1132, 88, ACCENT_TINT)
    stroke_rect(930, 56, 1132, 88, 2, ACCENT)
    draw_text(948, 65, "V0.2.0 VERIFIED", 2, ACCENT)

    # Main thesis
    draw_text(68, 148, "IMMUTABLE ZERO-ROOT", 6, INK)
    draw_text(68, 206, "SERVER OS API-FIRST", 6, INK)
    draw_text(68, 276, "PQ-TLS 1.3 MTLS + CEDAR PEP + EROFS DM-VERITY", 3, MUTED)

    # Architectural stack plates on right
    fill_rect(760, 146, 1128, 224, BG)
    stroke_rect(760, 146, 1128, 224, 2, STRONG)
    draw_text(786, 168, "IBCTL / BOASABA", 3, INK)
    draw_text(786, 198, "SPIFFE X.509 PQ-MTLS", 2, ACCENT)

    fill_rect(760, 250, 934, 336, ACCENT_TINT)
    stroke_rect(760, 250, 934, 336, 2, ACCENT)
    draw_text(778, 274, "OQUENAD", 3, ACCENT)
    draw_text(778, 304, "CEDAR + WAL", 2, INK)

    fill_rect(952, 250, 1128, 336, SIGNAL_TINT)
    stroke_rect(952, 250, 1128, 336, 2, SIGNAL)
    draw_text(972, 274, "IPISD", 3, SIGNAL)
    draw_text(972, 304, "PID 1 SYNC", 2, INK)

    fill_rect(760, 362, 1128, 442, BG)
    stroke_rect(760, 362, 1128, 442, 2, STRONG)
    draw_text(786, 384, "LINUX 6.12.121", 3, INK)
    draw_text(786, 414, "UKI + EROFS + TPM 2.0", 2, MUTED)

    # Connecting stems
    fill_rect(942, 224, 946, 250, ACCENT)
    fill_rect(942, 336, 946, 362, ACCENT)

    # Metrics band
    fill_rect(38, 480, 1162, 482, RULE)
    fill_rect(38, 482, 1162, 592, BAND)
    for mx, val, lbl in (
        (68, "5.475S", "DOGFOOD BOOT"),
        (340, "1.39 MIB", "IPISD PID 1 RSS"),
        (650, "6 / 6", "SYSTEM COTES"),
        (910, "0 ALERTS", "SAST / CODEQL"),
    ):
        draw_text(mx, 506, val, 4, ACCENT)
        draw_text(mx, 548, lbl, 2, MUTED)

    raw_rows = bytearray()
    stride = W * 3
    for y in range(H):
        raw_rows.append(0)
        raw_rows.extend(canvas[y * stride : (y + 1) * stride])

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    png_bytes = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    with open(dest_path, "wb") as fh:
        fh.write(png_bytes)


generate_og_card_png(os.path.join(out_dir, "assets/og-card.png"))

# Prune unused mdBook stock Open Sans / Source Code Pro bundle (~494.5 KiB) in favor of Work Sans / Bricolage / JetBrains Mono.
shutil.rmtree(os.path.join(docs_out, "fonts"), ignore_errors=True)

book_css_re = re.compile(r'theme/ibitus-book(?:-[0-9a-f]+)?\.css"')
book_js_re = re.compile(r'theme/ibitus-book(?:-[0-9a-f]+)?\.js"')
stock_font_link_re = re.compile(r'[ \t]*<link[^>]+href="[^"]*fonts/fonts[^"]*\.css"[^>]*>\s*\n?')
mdbook_theme_btn_re = re.compile(r'<button(\s+id="mdbook-theme-toggle")(?=[\s>])')
mdbook_theme_list_re = re.compile(r'<ul(\s+id="mdbook-theme-list")(?=[\s>])')
ibitus_theme_toggle_html = (
    '<button id="ibitus-theme-toggle" class="icon-button ibitus-theme-toggle" type="button">'
    '<span class="icon-to-dark">'
    '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>'
    '</svg>'
    '<span class="ibitus-sr-only">Switch to dark color scheme</span>'
    '</span>'
    '<span class="icon-to-light">'
    '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<circle cx="12" cy="12" r="4"/>'
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'
    '</svg>'
    '<span class="ibitus-sr-only">Switch to light color scheme</span>'
    '</span>'
    '</button>\n                        '
)
title_re = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)
empty_desc_re = re.compile(r'<meta\s+name="description"\s+content=""\s*/?>', re.IGNORECASE)
charset_re = re.compile(r'(<meta\s+charset="UTF-8"\s*/?>)', re.IGNORECASE)
inline_script_re = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
script_src_attr_re = re.compile(r"\bsrc\s*=", re.IGNORECASE)
sidebar_toggle_re = re.compile(r'<label(\s+id="mdbook-sidebar-toggle")(?=[\s>])')
menu_title_re = re.compile(r'<h1\s+class="menu-title">(.*?)</h1>', re.IGNORECASE | re.DOTALL)
searchbar_re = re.compile(r'<input([^>]*\bid="mdbook-searchbar"[^>]*)>', re.IGNORECASE)
right_buttons_re = re.compile(r'(<div\s+class="right-buttons">)', re.IGNORECASE)
page_wrapper_re = re.compile(r'(<div\s+id="mdbook-page-wrapper"\s+class="page-wrapper">)', re.IGNORECASE)
mdbook_content_re = re.compile(r'<div\s+id="mdbook-content"\s+class="content">', re.IGNORECASE)
checkbox_svg_re = re.compile(
    r'<p><label\s+class="checkbox-label"><input\s+class="checkbox-img"\s+type="checkbox">'
    r'<img\s+src="([^"]+\.svg)"\s+alt="([^"]*)"[^>]*>'
    r'<span\s+class="img-wrapper">.*?</span></label></p>',
    re.IGNORECASE | re.DOTALL,
)
bare_svg_re = re.compile(
    r'<p><img\s+src="([^"]+\.svg)"\s+alt="([^"]*)"[^>]*></p>',
    re.IGNORECASE,
)
any_svg_img_re = re.compile(r'<img\b([^>]*\bsrc="([^"]+\.svg)"[^>]*)>', re.IGNORECASE)
edit_url_src = 'https://github.com/fike/ibitus-os/edit/main/docs/../../docs/'
edit_url_dst = 'https://github.com/fike/ibitus-os/edit/main/docs/'


def svg_wh_attrs(src_url: str) -> tuple[str, str] | None:
    bn = os.path.basename(src_url.split("#", 1)[0].split("?", 1)[0])
    return svg_dims.get(bn)


def render_chart_figure(src_url: str, alt_raw: str) -> str:
    alt_esc = html.escape(html.unescape(alt_raw).strip() or "Architecture Diagram", quote=True)
    dims = svg_wh_attrs(src_url)
    wh = f' width="{dims[0]}" height="{dims[1]}"' if dims else ""
    return (
        '<figure class="ibitus-chart-figure">'
        f'<button type="button" class="ibitus-chart-trigger" aria-label="Zoom diagram: {alt_esc}">'
        f'<img src="{src_url}" alt="{alt_esc}"{wh} decoding="async">'
        '</button>'
        f'<figcaption class="ibitus-chart-bar"><span>{alt_esc}</span>'
        '<span class="ibitus-chart-hint">+ Click to zoom</span></figcaption>'
        '</figure>'
    )


def ensure_svg_img_dims(match: re.Match[str]) -> str:
    attrs, src_url = match.group(1), match.group(2)
    if re.search(r"\bwidth=", attrs, re.IGNORECASE) and re.search(r"\bheight=", attrs, re.IGNORECASE):
        return match.group(0)
    dims = svg_wh_attrs(src_url)
    if not dims:
        return match.group(0)
    return f'<img{attrs} width="{dims[0]}" height="{dims[1]}">'


def build_docs_csp(html_text: str) -> str:
    hashes: set[str] = set()
    for match in inline_script_re.finditer(html_text):
        attrs, body = match.group(1), match.group(2)
        if script_src_attr_re.search(attrs):
            continue
        normalized = body.replace("\r\n", "\n").replace("\r", "\n")
        if not normalized.strip():
            continue
        digest = base64.b64encode(hashlib.sha256(normalized.encode("utf-8")).digest()).decode("ascii")
        hashes.add(f"'sha256-{digest}'")
    script_src = " ".join(["'self'"] + sorted(hashes))
    return (
        '<meta http-equiv="Content-Security-Policy" '
        f'content="default-src \'self\'; script-src {script_src}; '
        'style-src \'self\' \'unsafe-inline\'; img-src \'self\' data:; font-src \'self\'; '
        'object-src \'none\'; base-uri \'self\'; form-action \'self\'">'
    )


for walk_root, _, files in os.walk(docs_out):
    rel_dir = os.path.relpath(walk_root, docs_out)
    root_rel = "" if rel_dir == "." else "../" * (rel_dir.count(os.sep) + 1)
    ibitus_home_html = (
        f'<a class="ibitus-home-link" href="{root_rel}../">'
        '<span class="ibitus-home-label">'
        '<span aria-hidden="true">&#x2190; </span>'
        '<span class="ibitus-home-full">IbitusOS </span>Home'
        '</span></a>\n                        '
    )
    for fn in files:
        if not fn.endswith(".html"):
            continue
        fp = os.path.join(walk_root, fn)
        with open(fp, "r", encoding="utf-8") as fh:
            text = fh.read()
        updated = text.replace(edit_url_src, edit_url_dst)
        updated = book_css_re.sub(lambda m: m.group(0)[:-1] + f'?v={book_css_hash}"', updated)
        updated = book_js_re.sub(lambda m: m.group(0)[:-1] + f'?v={book_js_hash}"', updated)
        updated = stock_font_link_re.sub("", updated)
        if 'id="ibitus-theme-toggle"' not in updated and mdbook_theme_btn_re.search(updated):
            updated = mdbook_theme_btn_re.sub(
                lambda m: ibitus_theme_toggle_html + f'<button hidden{m.group(1)}',
                updated,
                count=1,
            )
            updated = mdbook_theme_list_re.sub(
                lambda m: f'<ul hidden{m.group(1)}',
                updated,
                count=1,
            )
        if 'id="mdbook-sidebar-toggle"' in updated and 'role="button"' not in updated:
            updated = sidebar_toggle_re.sub(
                r'<label role="button" tabindex="0"\1',
                updated,
                count=1,
            )
        updated = menu_title_re.sub(
            lambda m: (
                '<p class="menu-title">IbitusOS<span class="ibitus-title-suffix"> Documentation</span></p>'
                if m.group(1).strip() == "IbitusOS Documentation"
                else f'<p class="menu-title">{m.group(1)}</p>'
            ),
            updated,
            count=1,
        )
        if 'id="mdbook-searchbar"' in updated:
            def fix_searchbar(m: re.Match[str]) -> str:
                attrs = m.group(1)
                attrs = attrs.replace(
                    'aria-describedby="searchresults-header"',
                    'aria-describedby="mdbook-searchresults-header"',
                )
                if 'aria-label=' not in attrs:
                    attrs = ' aria-label="Search documentation"' + attrs
                return f'<input{attrs}>'
            updated = searchbar_re.sub(fix_searchbar, updated, count=1)
        if 'class="ibitus-home-link"' not in updated and right_buttons_re.search(updated):
            updated = right_buttons_re.sub(
                lambda m, link=ibitus_home_html: m.group(1) + "\n                        " + link,
                updated,
                count=1,
            )
        if 'class="ibitus-skip-link"' not in updated and page_wrapper_re.search(updated):
            updated = page_wrapper_re.sub(
                r'\1\n            <a class="ibitus-skip-link" href="#mdbook-content">Skip to main content</a>',
                updated,
                count=1,
            )
        updated = mdbook_content_re.sub(
            '<div id="mdbook-content" class="content" tabindex="-1">',
            updated,
            count=1,
        )
        updated = checkbox_svg_re.sub(lambda m: render_chart_figure(m.group(1), m.group(2)), updated)
        updated = bare_svg_re.sub(lambda m: render_chart_figure(m.group(1), m.group(2)), updated)
        updated = any_svg_img_re.sub(ensure_svg_img_dims, updated)
        m_title = title_re.search(updated)
        raw_title = html.unescape(m_title.group(1)).strip() if m_title else "IbitusOS Documentation"
        clean_title = re.sub(r"\s+", " ", raw_title)
        escaped_desc = html.escape(f"IbitusOS Documentation — {clean_title}.", quote=True)
        desc_tag = f'<meta name="description" content="{escaped_desc}">'
        updated = empty_desc_re.sub(lambda _m, tag=desc_tag: tag, updated)
        if 'http-equiv="Content-Security-Policy"' not in updated:
            page_csp = build_docs_csp(updated)
            updated = charset_re.sub(lambda m, csp=page_csp: m.group(1) + "\n        " + csp, updated, count=1)
        if updated != text:
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write(updated)

required_outputs = [
    os.path.join(out_dir, "index.html"),
    os.path.join(out_dir, "404.html"),
    os.path.join(out_dir, "assets/og-card.png"),
    os.path.join(out_dir, "scripts/theme-init.js"),
    os.path.join(docs_out, "index.html"),
    os.path.join(out_dir, ".well-known/security.txt"),
]
for req in required_outputs:
    if not os.path.isfile(req):
        raise SystemExit(f"ERROR: site build incomplete, missing {req}")

with open(os.path.join(out_dir, "assets/og-card.png"), "rb") as fh:
    png_hdr = fh.read(24)
if png_hdr[:8] != b"\x89PNG\r\n\x1a\n" or struct.unpack(">II", png_hdr[16:24]) != (1200, 630):
    raise SystemExit("ERROR: assets/og-card.png must be a valid 1200x630 PNG")

if os.path.exists(os.path.join(docs_out, "fonts")):
    raise SystemExit("ERROR: stock mdBook fonts directory should have been removed")

with open(os.path.join(docs_out, "index.html"), "r", encoding="utf-8") as fh:
    docs_index_html = fh.read()
for marker in (
    'id="ibitus-theme-toggle"',
    '<meta name="color-scheme" content="light dark">',
    'class="ibitus-skip-link"',
    'class="ibitus-home-link"',
    '<p class="menu-title">',
    'role="button" tabindex="0" id="mdbook-sidebar-toggle"',
    'aria-describedby="mdbook-searchresults-header"',
    'aria-label="Search documentation"',
):
    if marker not in docs_index_html:
        raise SystemExit(f"ERROR: docs/index.html missing expected pre-rendered marker: {marker}")

# Verify relative links in raw docs/*.md, index.html, 404.html, and CSS font URLs resolve.
md_link_re = re.compile(r'\[[^\]]*\]\(([^)\s]+)\)')
broken = []

for walk_root, _, files in os.walk(raw_docs_dir):
    for fn in files:
        if not fn.endswith(".md"):
            continue
        fp = os.path.join(walk_root, fn)
        with open(fp, "r", encoding="utf-8") as fh:
            content = fh.read()
        for match in md_link_re.finditer(content):
            href = match.group(1)
            if href.startswith(("http://", "https://", "mailto:", "#")):
                continue
            clean = unquote(href.split("#", 1)[0].split("?", 1)[0])
            if not clean:
                continue
            resolved = os.path.normpath(os.path.join(walk_root, clean))
            if not os.path.exists(resolved):
                broken.append(f"{os.path.relpath(fp, raw_docs_dir)} -> {href}")

html_attr_re = re.compile(r'(?:href|src)="([^"]+)"')


def check_html_links(rel_name: str) -> None:
    path = os.path.join(out_dir, rel_name)
    with open(path, "r", encoding="utf-8") as fh:
        html_text = fh.read()
    for match in html_attr_re.finditer(html_text):
        url = match.group(1)
        if url.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = unquote(url.split("#", 1)[0].split("?", 1)[0])
        if not clean or (base_path and clean in (base_path, base_prefix)) or (not base_path and clean == "/"):
            resolved = os.path.join(out_dir, "index.html")
        elif base_path and clean.startswith(base_prefix):
            rel_clean = clean[len(base_prefix):]
            resolved = os.path.normpath(os.path.join(out_dir, rel_clean))
            if clean.endswith("/"):
                resolved = os.path.join(resolved, "index.html")
        else:
            resolved = os.path.normpath(os.path.join(out_dir, clean.lstrip("/")))
            if clean.endswith("/"):
                resolved = os.path.join(resolved, "index.html")
        if not os.path.exists(resolved):
            broken.append(f"site/{rel_name} -> {url} (resolved: {resolved})")


check_html_links("index.html")
check_html_links("404.html")

css_url_re = re.compile(r'url\((["\']?)([^)"\'\s]+)\1\)')
for css_base, css_path in (
    (os.path.join(out_dir, "styles"), os.path.join(out_dir, "styles/main.css")),
    (os.path.join(docs_out, "theme"), os.path.join(mdbook_dir, "theme/ibitus-book.css")),
):
    with open(css_path, "r", encoding="utf-8") as fh:
        css_text = fh.read()
    for match in css_url_re.finditer(css_text):
        asset_url = match.group(2)
        if asset_url.startswith(("data:", "http://", "https://")):
            continue
        clean = unquote(asset_url.split("#", 1)[0].split("?", 1)[0])
        resolved = os.path.normpath(os.path.join(css_base, clean))
        if not os.path.exists(resolved):
            broken.append(f"{os.path.relpath(css_path, out_dir)} -> {asset_url} (resolved: {resolved})")

if broken:
    raise SystemExit("ERROR: broken internal links detected:\n  - " + "\n  - ".join(broken))

# HTML/DOM structure, meta description, CSP, and font hygiene check across built portal.
VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})


class PortalDomValidator(HTMLParser):
    def __init__(self, rel_path: str) -> None:
        super().__init__(convert_charrefs=False)
        self.rel_path = rel_path
        self.stack: list[str] = []
        self.svg_depth = 0
        self.errors: list[str] = []
        self.descriptions: list[str] = []
        self.csp_values: list[str] = []
        self.h1_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "h1":
            self.h1_count += 1
        if t == "img" and (not attr_map.get("width") or not attr_map.get("height")):
            self.errors.append(f"{self.rel_path}: <img> missing explicit width/height: {attr_map.get('src', '')}")
        if t == "meta":
            if attr_map.get("name", "").lower() == "description":
                self.descriptions.append(attr_map.get("content", ""))
            if attr_map.get("http-equiv", "").lower() == "content-security-policy":
                self.csp_values.append(attr_map.get("content", ""))
        if t in VOID_TAGS:
            return
        if t == "figure" and "p" in self.stack:
            self.errors.append(f"{self.rel_path}: invalid <figure> nested inside <p>")
        if t == "svg":
            self.svg_depth += 1
        self.stack.append(t)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "meta":
            if attr_map.get("name", "").lower() == "description":
                self.descriptions.append(attr_map.get("content", ""))
            if attr_map.get("http-equiv", "").lower() == "content-security-policy":
                self.csp_values.append(attr_map.get("content", ""))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in VOID_TAGS:
            return
        if not self.stack:
            self.errors.append(f"{self.rel_path}: unexpected closing </{t}>")
            return
        if self.stack[-1] == t:
            self.stack.pop()
            if t == "svg" and self.svg_depth > 0:
                self.svg_depth -= 1
            return
        # Allow HTML5 optional omitted </p> before block elements only in generated mdBook prose?
        # Keep strict for landing & docs markup so unclosed <div class="plate-header"> always fails.
        self.errors.append(
            f"{self.rel_path}: mismatched </{t}> (expected </{self.stack[-1]}>)"
        )

    def finish(self) -> list[str]:
        if self.stack:
            self.errors.append(f"{self.rel_path}: unclosed element(s): {self.stack}")
        if self.rel_path != "docs/toc.html" and (not self.descriptions or any(not d.strip() for d in self.descriptions)):
            self.errors.append(f"{self.rel_path}: missing or empty <meta name=\"description\">")
        if not self.csp_values:
            self.errors.append(f"{self.rel_path}: missing Content-Security-Policy <meta>")
        else:
            for csp in self.csp_values:
                for directive in csp.split(";"):
                    d = directive.strip()
                    if d.lower().startswith("script-src") and "'unsafe-inline'" in d:
                        self.errors.append(f"{self.rel_path}: CSP script-src must not allow 'unsafe-inline'")
        if self.rel_path not in ("docs/toc.html", "docs/print.html") and self.h1_count != 1:
            self.errors.append(f"{self.rel_path}: expected exactly 1 <h1>, found {self.h1_count}")
        return self.errors


dom_errors = []
html_files = [os.path.join(out_dir, "index.html"), os.path.join(out_dir, "404.html")]
for walk_root, _, files in os.walk(docs_out):
    for fn in sorted(files):
        if fn.endswith(".html"):
            html_files.append(os.path.join(walk_root, fn))

for fp in html_files:
    rel = os.path.relpath(fp, out_dir)
    with open(fp, "r", encoding="utf-8") as fh:
        body = fh.read()
    if "fonts/fonts-" in body:
        dom_errors.append(f"{rel}: stale reference to removed stock fonts/fonts-*.css")
    parser = PortalDomValidator(rel)
    parser.feed(body)
    parser.close()
    dom_errors.extend(parser.finish())

if dom_errors:
    raise SystemExit("ERROR: HTML/DOM validation failed:\n  - " + "\n  - ".join(dom_errors))

print(
    f"Verified build into {out_dir} "
    f"(css={css_hash}, js={js_hash}, theme_init={theme_init_hash}, book_css={book_css_hash}, book_js={book_js_hash}, "
    f"{len(html_files)} HTML pages validated, 0 broken links)."
)
PY
