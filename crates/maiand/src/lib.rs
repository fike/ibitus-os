// SPDX-License-Identifier: Apache-2.0
//! Zero-SSH observability, procfs/cgroup inspection, `/dev/kmsg` streaming, and support bundles (`maiand`).

#![forbid(unsafe_code)]

pub mod bundle;
pub mod kmsg;
pub mod procfs;
pub mod server;
pub mod service;
