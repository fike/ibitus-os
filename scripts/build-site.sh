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
import sys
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


if os.path.isdir(docs_assets_dir):
    for fn in sorted(os.listdir(docs_assets_dir)):
        if not fn.endswith(".svg") or fn.endswith((".light.svg", ".dark.svg")):
            continue
        base_path = os.path.join(docs_assets_dir, fn)
        with open(base_path, "r", encoding="utf-8") as fh:
            raw_svg = fh.read()
        light_text, dark_text = split_dark_media(raw_svg)
        stem = fn[:-4]
        with open(os.path.join(docs_assets_dir, f"{stem}.light.svg"), "w", encoding="utf-8") as fh:
            fh.write(light_text)
        with open(os.path.join(docs_assets_dir, f"{stem}.dark.svg"), "w", encoding="utf-8") as fh:
            fh.write(dark_text)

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
edit_url_src = 'https://github.com/fike/ibitus-os/edit/main/docs/../../docs/'
edit_url_dst = 'https://github.com/fike/ibitus-os/edit/main/docs/'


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
    os.path.join(out_dir, "scripts/theme-init.js"),
    os.path.join(docs_out, "index.html"),
    os.path.join(out_dir, ".well-known/security.txt"),
]
for req in required_outputs:
    if not os.path.isfile(req):
        raise SystemExit(f"ERROR: site build incomplete, missing {req}")

if os.path.exists(os.path.join(docs_out, "fonts")):
    raise SystemExit("ERROR: stock mdBook fonts directory should have been removed")

with open(os.path.join(docs_out, "index.html"), "r", encoding="utf-8") as fh:
    docs_index_html = fh.read()
if 'id="ibitus-theme-toggle"' not in docs_index_html:
    raise SystemExit("ERROR: docs/index.html missing pre-rendered #ibitus-theme-toggle")
if '<meta name="color-scheme" content="light dark">' not in docs_index_html:
    raise SystemExit('ERROR: docs/index.html missing <meta name="color-scheme" content="light dark">')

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

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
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
