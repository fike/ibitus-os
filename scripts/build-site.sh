#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds static portal (site/) + zero-duplication mdBook docs (docs/) into .site-dist/
# with deterministic asset cache-busting hashes and internal link verification.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_DIR="${REPO_ROOT}/.site-dist"

usage() {
    cat <<EOF
Usage: $(basename "$0") [--out DIR]

Assembles site/ and compiles docs/ via mdbook into DIR (default: .site-dist).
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
mdbook build "${MDBOOK_DIR}" -d "${DOCS_OUT}"

python3 - "${SITE_DIR}" "${MDBOOK_DIR}" "${OUT_DIR}" "${DOCS_OUT}" "${REPO_ROOT}/docs" <<'PY'
import hashlib
import os
import re
import sys
from urllib.parse import unquote

site_dir, mdbook_dir, out_dir, docs_out, raw_docs_dir = sys.argv[1:6]


def short_hash(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:12]


css_hash = short_hash(os.path.join(site_dir, "styles/main.css"))
js_hash = short_hash(os.path.join(site_dir, "scripts/main.js"))
book_css_hash = short_hash(os.path.join(mdbook_dir, "theme/ibitus-book.css"))
book_js_hash = short_hash(os.path.join(mdbook_dir, "theme/ibitus-book.js"))

replacements_site = [
    ('./styles/main.css"', f'./styles/main.css?v={css_hash}"'),
    ('./scripts/main.js"', f'./scripts/main.js?v={js_hash}"'),
    ('/ibitus-os/styles/main.css"', f'/ibitus-os/styles/main.css?v={css_hash}"'),
    ('/ibitus-os/scripts/main.js"', f'/ibitus-os/scripts/main.js?v={js_hash}"'),
]

for name in ("index.html", "404.html"):
    target = os.path.join(out_dir, name)
    with open(target, "r", encoding="utf-8") as fh:
        text = fh.read()
    for src, dst in replacements_site:
        text = text.replace(src, dst)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(text)

book_css_re = re.compile(r'theme/ibitus-book(?:-[0-9a-f]+)?\.css"')
book_js_re = re.compile(r'theme/ibitus-book(?:-[0-9a-f]+)?\.js"')
edit_url_src = 'https://github.com/fike/ibitus-os/edit/main/docs/../../docs/'
edit_url_dst = 'https://github.com/fike/ibitus-os/edit/main/docs/'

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
        if updated != text:
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write(updated)

required_outputs = [
    os.path.join(out_dir, "index.html"),
    os.path.join(out_dir, "404.html"),
    os.path.join(docs_out, "index.html"),
    os.path.join(out_dir, ".well-known/security.txt"),
]
for req in required_outputs:
    if not os.path.isfile(req):
        raise SystemExit(f"ERROR: site build incomplete, missing {req}")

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


def check_html_links(rel_name: str, strip_prefix: str = "") -> None:
    path = os.path.join(out_dir, rel_name)
    with open(path, "r", encoding="utf-8") as fh:
        html_text = fh.read()
    for match in html_attr_re.finditer(html_text):
        url = match.group(1)
        if url.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = unquote(url.split("#", 1)[0].split("?", 1)[0])
        if strip_prefix and clean.startswith(strip_prefix):
            clean = clean[len(strip_prefix):]
        if not clean:
            resolved = os.path.join(out_dir, "index.html")
        else:
            resolved = os.path.normpath(os.path.join(out_dir, clean.lstrip("/")))
            if clean.endswith("/"):
                resolved = os.path.join(resolved, "index.html")
        if not os.path.exists(resolved):
            broken.append(f"site/{rel_name} -> {url} (resolved: {resolved})")


check_html_links("index.html")
check_html_links("404.html", strip_prefix="/ibitus-os/")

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

print(
    f"Verified build into {out_dir} "
    f"(css={css_hash}, js={js_hash}, book_css={book_css_hash}, book_js={book_js_hash}, 0 broken links)."
)
PY
