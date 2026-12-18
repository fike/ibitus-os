---
name: uirapia-custom-rule-author
description: "Authors, tests, and confines organization declarative YAML Tree-sitter custom SAST rules (--rules and uirapia.toml [rules].dirs) for Uirapia without editing Rust code."
license: Apache-2.0
---

# Author Organization Custom YAML SAST Rules (`ADR 0011`)

Activate this skill when an AppSec or platform team wants to enforce organization-specific coding guardrails (banned internal APIs, unsafe wrappers, deprecated crypto helpers) using Uirapia's declarative YAML `Tree-sitter` SAST rule packs.

## 1. Design the Rule Manifest

Create a `.yaml` or `.yml` file inside a repository-confined directory (recommended: `.uirapia/rules/<topic>.yaml`; multi-document `---` manifests are supported):

```yaml
# SPDX-License-Identifier: Apache-2.0
id: ORG-PY-001
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
owasp: "A02:2021"
message: "Banned legacy `hashlib.md5()` helper invoked."
remediation: "Replace with `hashlib.sha256()` or `hashlib.blake2b()`."
references:
  - https://cwe.mitre.org/data/definitions/327.html
prefilters:
  - hashlib.md5
query: |
  (call
    function: (attribute
      object: (identifier) @mod
      attribute: (identifier) @fn) @finding
    (#eq? @mod "hashlib")
    (#eq? @fn "md5"))
```

### Schema & Safety Constraints
- **`id`:** Use an organization prefix (e.g., `ORG-*`, `ACME-*`). Colliding with built-in `UIRAPIA-*` IDs or duplicating IDs fails with exit code `2`.
- **`languages`:** `python` (`py`), `javascript` (`js`, `jsx`), `typescript` (compiles for **both** `.ts` and `.tsx`), `ts` (`.ts` only), `tsx` (`.tsx` only), `go` (`golang`), `rust` (`rs`), `java`, `php`, `c`, `cpp` (`c++`, `cxx`), `ruby` (`rb`).
- **`prefilters` (recommended):** Literal substrings checked before executing the `Tree-sitter` query so unrelated files skip query evaluation.
- **Captures:** Anchor findings with `@finding` (fallback precedence: `@sink` / `@vuln` -> first non-`_` capture).
- **Guardrails:** Keep files `<= 256 KiB`, queries `<= 32 KiB`, no YAML anchors/aliases (`&`/`*`), no unknown keys, and no symlinks.

## 2. Wire Into `uirapia.toml` & Verify With Paired Fixtures

1. Register the directory in `uirapia.toml` (confined inside workspace root):
   ```toml
   [rules]
   dirs = [".uirapia/rules"]
   ```
2. Verify compilation and registration:
   - CLI: `uirapia rules --rules .uirapia/rules --format json`
   - MCP: `uirapia_list_rules` and `uirapia_explain_rule` with `{"rule_id": "ORG-PY-001"}`
3. Test against **both** an `unsafe` sample (asserting expected `file:line` match) and a `safe` sample (asserting `0` false positives):
   - CLI: `uirapia scan ./tests/rule-fixtures --rules .uirapia/rules --format json`
   - MCP: `uirapia_scan` with `{"path": "tests/rule-fixtures", "rules_dir": ".uirapia/rules"}`
4. Confirm exit code `2` never occurs on invalid queries and that `uirapia scan . --format sarif` emits the custom rule under `driver.rules`.
