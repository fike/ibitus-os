---
name: pid1-and-cgroupv2-hardening
description: "Guide for safely modifying ipisd PID 1 supervision, cgroup v2 init.scope leaf delegation, KSPP sysctls, and System Cotis manifest validation."
license: Apache-2.0
---

# PID 1 & Cgroup v2 Hardening (`ipisd`)

Follow these steps whenever modifying `crates/ipisd`:

1. **Preserve Minimalism (ADR-0003):** Never add async runtimes, TLS libraries, or Protobuf code to `crates/ipisd/Cargo.toml`. Keep supervisor event tracking strictly inside `MAX_EVENTS = 256`.
2. **Enforce `init.scope` Before Delegation:** Always test `CgroupV2Manager::init_root_leaf` in tempdirs confirming PID migration happens prior to writing `+cpu +memory +io +pids` to `cgroup.subtree_control`.
3. **Hardened Sysctl & Manifest Invariants:** Verify `BootPlan::default()` keeps `kernel.io_uring_disabled = 2` and `SystemManifest::validate()` rejects shells (`/bin/sh`, `/bin/bash`, `sshd`, `sudo`), relative paths, and zero limits.
4. **Verify:**
   `cargo test -p ipisd --locked`
   `cargo mutants -p ipisd --file crates/ipisd/src/manifest.rs --file crates/ipisd/src/cgroup.rs --in-place --no-shuffle --timeout 30`
