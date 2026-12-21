// SPDX-License-Identifier: Apache-2.0
//! Zero-SSH observability, procfs/cgroup inspection, `/dev/kmsg` streaming, `pstore` crash
//! collection, hardware telemetry, `WatchEvents`, OpenMetrics/OTLP export, and support bundles (`maiand`).

#![forbid(unsafe_code)]

pub mod bundle;
pub mod events;
pub mod hardware;
pub mod kmsg;
pub mod metrics;
pub mod procfs;
pub mod pstore;
pub mod server;
pub mod service;
