// SPDX-License-Identifier: Apache-2.0
//! Typed error hierarchy for `ibctl` CLI parsing, client transport, formatting, and file I/O.

use std::ffi::OsStr;

use quatiara::transport::TransportError;
use thiserror::Error;

use crate::client::ClientError;
use crate::format::sanitize_cell;

/// Structured errors returned by `ibctl` operations instead of stringly-typed errors.
#[derive(Debug, Error)]
pub enum IbctlError {
    /// Command-line argument parsing failed.
    #[error("{0}")]
    Clap(#[from] clap::Error),
    /// Remote mTLS transport or gRPC RPC failed.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// Local filesystem read/write or stdout flush failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Caller supplied an invalid CLI flag value or combination.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// One or more `ibctl doctor` readiness checks failed.
    #[error("doctor readiness check failed: {passed}/{total} checks passed")]
    DoctorUnhealthy {
        /// Count of passing readiness checks.
        passed: usize,
        /// Total count of readiness checks executed.
        total: usize,
    },
    /// One or more nodes failed during `--nodes` fan-out execution.
    #[error("multi-node fan-out failed on {failed}/{total} node(s)")]
    FanoutFailed {
        /// Count of nodes that failed.
        failed: usize,
        /// Total count of target nodes.
        total: usize,
    },
    /// Remote interactive debug session exited with a non-zero exit code.
    #[error("debug session exited with code {0}")]
    DebugSessionExited(i32),
    /// Remote interactive debug session hit its stream deadline.
    #[error("debug session timed out after {0}s")]
    DebugSessionTimedOut(u64),
    /// Operator declined confirmation for a destructive command.
    #[error("{0}")]
    Aborted(String),
    /// Concurrent background task panicked or was cancelled.
    #[error("internal task error: {0}")]
    TaskJoin(String),
}

impl IbctlError {
    /// Returns the documented stable process exit code for this error (`1..=6` or debug exit code).
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Clap(_) | Self::InvalidArgument(_) => 2,
            Self::Client(ClientError::Transport(TransportError::InvalidEndpoint(_))) => 2,
            Self::Client(ClientError::Rpc(status))
                if matches!(
                    status.code(),
                    tonic::Code::Unauthenticated | tonic::Code::PermissionDenied
                ) =>
            {
                3
            }
            Self::Client(ClientError::Transport(
                TransportError::Tls(_) | TransportError::Spiffe(_),
            )) => 3,
            Self::Client(ClientError::Rpc(status))
                if matches!(
                    status.code(),
                    tonic::Code::Unavailable | tonic::Code::DeadlineExceeded
                ) =>
            {
                4
            }
            Self::Client(ClientError::Transport(TransportError::Transport(_))) => 4,
            Self::DoctorUnhealthy { .. } => 5,
            Self::FanoutFailed { .. } => 6,
            Self::DebugSessionExited(code) => {
                u8::try_from(*code).ok().filter(|&c| c != 0).unwrap_or(1)
            }
            Self::Client(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::DebugSessionTimedOut(_)
            | Self::Aborted(_)
            | Self::TaskJoin(_) => 1,
        }
    }

    /// Returns a stable machine-readable error code identifier for JSON error output.
    #[must_use]
    pub fn error_code_str(&self) -> &'static str {
        match self {
            Self::Clap(_) => "usage_error",
            Self::InvalidArgument(_) => "invalid_argument",
            Self::Client(ClientError::Rpc(status)) => match status.code() {
                tonic::Code::Unauthenticated => "unauthenticated",
                tonic::Code::PermissionDenied => "permission_denied",
                tonic::Code::Unavailable => "unavailable",
                tonic::Code::DeadlineExceeded => "deadline_exceeded",
                tonic::Code::InvalidArgument => "invalid_argument",
                tonic::Code::NotFound => "not_found",
                tonic::Code::AlreadyExists => "already_exists",
                tonic::Code::FailedPrecondition => "failed_precondition",
                tonic::Code::ResourceExhausted => "resource_exhausted",
                tonic::Code::Unimplemented => "unimplemented",
                _ => "rpc_error",
            },
            Self::Client(ClientError::Transport(err)) => match err {
                TransportError::InvalidEndpoint(_) => "invalid_argument",
                TransportError::Tls(_) | TransportError::Spiffe(_) => "tls_error",
                TransportError::Pem(_) => "pem_error",
                TransportError::Transport(_) => "transport_error",
            },
            Self::Client(ClientError::BundleIntegrity(_)) => "bundle_integrity",
            Self::Client(ClientError::StreamLimitExceeded(_)) => "stream_limit_exceeded",
            Self::DoctorUnhealthy { .. } => "doctor_unhealthy",
            Self::FanoutFailed { .. } => "fanout_failed",
            Self::DebugSessionExited(_) => "debug_session_exited",
            Self::DebugSessionTimedOut(_) => "debug_session_timed_out",
            Self::Aborted(_) => "aborted",
            Self::Io(_) => "io_error",
            Self::Json(_) | Self::TaskJoin(_) => "runtime_error",
        }
    }

    /// Returns an actionable operator remediation hint when available.
    #[must_use]
    pub fn remediation_hint(&self) -> Option<&'static str> {
        match self {
            Self::Client(ClientError::Rpc(status)) => match status.code() {
                tonic::Code::Unauthenticated => Some(
                    "check operator X.509-SVID certificate, private key, and CA trust bundle validity",
                ),
                tonic::Code::PermissionDenied => Some(
                    "verify Cedar policy grants this SPIFFE identity the required action on the node",
                ),
                tonic::Code::Unavailable => Some(
                    "confirm oquenad is running, endpoint URI is correct, and firewall/UDS permissions allow access",
                ),
                tonic::Code::DeadlineExceeded => Some(
                    "retry with a larger --timeout-secs value or inspect node load with ibctl doctor",
                ),
                tonic::Code::NotFound => Some(
                    "verify the target resource ID exists using the corresponding list command",
                ),
                tonic::Code::AlreadyExists => Some(
                    "choose a unique identifier or inspect the existing resource before retrying",
                ),
                tonic::Code::FailedPrecondition => Some(
                    "check node state preconditions (for example active slot, stopped Cotis, or confirmed boot)",
                ),
                tonic::Code::ResourceExhausted => Some(
                    "free unused resources or close concurrent streaming sessions before retrying",
                ),
                tonic::Code::Unimplemented => {
                    Some("this RPC is not yet implemented by the target daemon version")
                }
                tonic::Code::InvalidArgument => {
                    Some("check command arguments and manifest fields against ibctl --help")
                }
                _ => None,
            },
            Self::Client(ClientError::Transport(err)) => match err {
                TransportError::InvalidEndpoint(_) => {
                    Some("use unix:///abs/path or https://host:port")
                }
                TransportError::Pem(_) => Some(
                    "verify CA, client certificate, and client key files exist as readable PEM files",
                ),
                TransportError::Tls(_) => Some(
                    "verify server PQ-TLS 1.3 mTLS trust bundle, certificate expiry, and --server-name",
                ),
                TransportError::Spiffe(_) => Some(
                    "verify --trust-domain matches spiffe://<trust_domain>/system/oquenad on the node certificate",
                ),
                TransportError::Transport(_) => {
                    Some("confirm oquenad is reachable at the configured endpoint and retry")
                }
            },
            Self::DoctorUnhealthy { .. } => {
                Some("inspect each FAIL row HINT above, or pass --profile dogfood for lab VMs")
            }
            Self::FanoutFailed { .. } => {
                Some("review per-node errors above and re-run only the failed contexts")
            }
            _ => None,
        }
    }

    /// Formats the error for stderr either as ANSI-safe human text or structured JSON.
    #[must_use]
    pub fn format_error_output(&self, json_mode: bool) -> String {
        let sanitized = sanitize_cell(&self.to_string());
        let hint = self.remediation_hint();
        if json_mode {
            let payload = serde_json::json!({
                "error": sanitized,
                "code": self.error_code_str(),
                "exit_code": self.exit_code(),
                "hint": hint,
            });
            return serde_json::to_string_pretty(&payload).unwrap_or_else(|_| {
                "{\"error\":\"serialization failed\",\"code\":\"runtime_error\",\"exit_code\":1,\"hint\":null}"
                    .to_owned()
            });
        }
        match hint {
            Some(h) => format!("ibctl error: {sanitized}\nhint: {h}"),
            None => format!("ibctl error: {sanitized}"),
        }
    }
}

/// Scans raw CLI arguments (stopping at `--`) to detect `-o json` or `--output json`.
#[must_use]
pub fn args_request_json_output<I, T>(args: I) -> bool
where
    I: IntoIterator<Item = T>,
    T: AsRef<OsStr>,
{
    let mut expect_output_val = false;
    for arg in args {
        let s = arg.as_ref().to_string_lossy();
        if expect_output_val {
            return s.eq_ignore_ascii_case("json");
        }
        if s == "--" {
            break;
        }
        if s == "-o" || s == "--output" {
            expect_output_val = true;
            continue;
        }
        if let Some(val) = s
            .strip_prefix("--output=")
            .or_else(|| s.strip_prefix("-o="))
        {
            return val.eq_ignore_ascii_case("json");
        }
        if let Some(val) = s.strip_prefix("-o")
            && !val.is_empty()
        {
            return val.eq_ignore_ascii_case("json");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn maps_exit_codes_hints_and_json_errors() {
        assert_eq!(IbctlError::InvalidArgument("bad".to_owned()).exit_code(), 2);
        assert_eq!(
            IbctlError::Client(ClientError::Transport(TransportError::InvalidEndpoint(
                "http://bad".to_owned()
            )))
            .exit_code(),
            2
        );
        let denied = IbctlError::Client(ClientError::Rpc(tonic::Status::permission_denied(
            "\x1b[31mdeny\x1b[0m",
        )));
        assert_eq!(denied.exit_code(), 3);
        assert!(denied.remediation_hint().unwrap().contains("Cedar"));
        assert_eq!(
            IbctlError::Client(ClientError::Transport(TransportError::Tls(
                "bad".to_owned()
            )))
            .exit_code(),
            3
        );
        let unavail = IbctlError::Client(ClientError::Rpc(tonic::Status::unavailable("down")));
        assert_eq!(unavail.exit_code(), 4);
        assert!(unavail.remediation_hint().unwrap().contains("oquenad"));
        assert_eq!(
            IbctlError::DoctorUnhealthy {
                passed: 4,
                total: 7
            }
            .exit_code(),
            5
        );
        assert_eq!(
            IbctlError::FanoutFailed {
                failed: 1,
                total: 2
            }
            .exit_code(),
            6
        );
        assert_eq!(IbctlError::DebugSessionExited(42).exit_code(), 42);
        assert_eq!(IbctlError::DebugSessionExited(0).exit_code(), 1);
        assert_eq!(IbctlError::Aborted("no".to_owned()).exit_code(), 1);

        let json_str = denied.format_error_output(true);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["code"], "permission_denied");
        assert_eq!(parsed["exit_code"], 3);
        assert!(!parsed["error"].as_str().unwrap().contains('\x1b'));
        assert!(parsed["hint"].as_str().unwrap().contains("Cedar"));

        let text = unavail.format_error_output(false);
        assert!(text.contains("ibctl error:"));
        assert!(text.contains("\nhint:"));

        assert!(args_request_json_output(["ibctl", "-o", "json", "node"]));
        assert!(args_request_json_output(["ibctl", "-ojson", "--bad-flag"]));
        assert!(args_request_json_output(["ibctl", "-oJSON", "node"]));
        assert!(args_request_json_output(["ibctl", "--output=json", "node"]));
        assert!(args_request_json_output(["ibctl", "-o=json", "node"]));
        assert!(args_request_json_output(["ibctl", "--output", "json"]));
        assert!(!args_request_json_output(["ibctl", "-otable", "node"]));
        assert!(!args_request_json_output(["ibctl", "--output", "table"]));
        assert!(!args_request_json_output(["ibctl", "--", "-o", "json"]));

        // Exhaustive error_code_str and remediation_hint coverage across RPC & transport variants.
        for (code, expected_str, has_hint) in [
            (tonic::Code::Unauthenticated, "unauthenticated", true),
            (tonic::Code::PermissionDenied, "permission_denied", true),
            (tonic::Code::Unavailable, "unavailable", true),
            (tonic::Code::DeadlineExceeded, "deadline_exceeded", true),
            (tonic::Code::InvalidArgument, "invalid_argument", true),
            (tonic::Code::NotFound, "not_found", true),
            (tonic::Code::AlreadyExists, "already_exists", true),
            (tonic::Code::FailedPrecondition, "failed_precondition", true),
            (tonic::Code::ResourceExhausted, "resource_exhausted", true),
            (tonic::Code::Unimplemented, "unimplemented", true),
            (tonic::Code::Internal, "rpc_error", false),
        ] {
            let err = IbctlError::Client(ClientError::Rpc(tonic::Status::new(code, "m")));
            assert_eq!(err.error_code_str(), expected_str);
            assert_eq!(err.remediation_hint().is_some(), has_hint);
        }
        assert_eq!(
            IbctlError::Clap(clap::Error::new(clap::error::ErrorKind::InvalidValue))
                .error_code_str(),
            "usage_error"
        );
        assert_eq!(
            IbctlError::InvalidArgument("x".to_owned()).error_code_str(),
            "invalid_argument"
        );
        let transport_err = tonic::transport::Endpoint::from_static("http://127.0.0.1:1")
            .connect_timeout(std::time::Duration::from_millis(200))
            .connect()
            .await
            .unwrap_err();
        for (te, expected_str, expected_exit) in [
            (
                TransportError::InvalidEndpoint("e".to_owned()),
                "invalid_argument",
                2,
            ),
            (TransportError::Tls("t".to_owned()), "tls_error", 3),
            (
                TransportError::Spiffe(quatiara::spiffe::SpiffeError::InvalidTrustDomain(
                    "s".to_owned(),
                )),
                "tls_error",
                3,
            ),
            (TransportError::Pem("p".to_owned()), "pem_error", 1),
            (
                TransportError::Transport(transport_err),
                "transport_error",
                4,
            ),
        ] {
            let err = IbctlError::Client(ClientError::Transport(te));
            assert_eq!(err.error_code_str(), expected_str);
            assert_eq!(err.exit_code(), expected_exit);
            assert!(err.remediation_hint().is_some());
        }
        assert_eq!(
            IbctlError::Client(ClientError::BundleIntegrity("b".to_owned())).error_code_str(),
            "bundle_integrity"
        );
        assert_eq!(
            IbctlError::Client(ClientError::StreamLimitExceeded("l".to_owned())).error_code_str(),
            "stream_limit_exceeded"
        );
        assert_eq!(
            IbctlError::DoctorUnhealthy {
                passed: 1,
                total: 7
            }
            .error_code_str(),
            "doctor_unhealthy"
        );
        assert!(
            IbctlError::DoctorUnhealthy {
                passed: 1,
                total: 7
            }
            .remediation_hint()
            .is_some()
        );
        assert_eq!(
            IbctlError::FanoutFailed {
                failed: 1,
                total: 2
            }
            .error_code_str(),
            "fanout_failed"
        );
        assert!(
            IbctlError::FanoutFailed {
                failed: 1,
                total: 2
            }
            .remediation_hint()
            .is_some()
        );
        assert_eq!(
            IbctlError::DebugSessionExited(7).error_code_str(),
            "debug_session_exited"
        );
        assert_eq!(
            IbctlError::DebugSessionTimedOut(5).error_code_str(),
            "debug_session_timed_out"
        );
        assert_eq!(
            IbctlError::Aborted("a".to_owned()).error_code_str(),
            "aborted"
        );
        assert_eq!(
            IbctlError::Io(std::io::Error::other("io")).error_code_str(),
            "io_error"
        );
        assert_eq!(
            IbctlError::TaskJoin("j".to_owned()).error_code_str(),
            "runtime_error"
        );
        let no_hint = IbctlError::Aborted("cancelled".to_owned()).format_error_output(false);
        assert_eq!(no_hint, "ibctl error: cancelled");
    }
}
