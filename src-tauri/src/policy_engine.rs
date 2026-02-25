use crate::{
    manifest_store::{FilesystemScope, ManifestServer, RiskLevel},
    sandbox_shim::{self, SandboxCoverageLevel},
};
use serde::Serialize;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PolicySeverity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyViolation {
    pub rule_id: String,
    pub title: String,
    pub severity: PolicySeverity,
    pub description: String,
    pub recommendation: String,
}

pub fn evaluate_server(server: &ManifestServer) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();

    if !server.managed {
        violations.push(PolicyViolation {
            rule_id: "P-EXT-001".to_string(),
            title: "External server is unverified".to_string(),
            severity: PolicySeverity::Medium,
            description:
                "Server was discovered from a client config and is not under manager-controlled installation."
                    .to_string(),
            recommendation:
                "Convert the server to managed so capabilities and output sync run under manager control."
                    .to_string(),
        });
    }

    if server.risk_score.level == RiskLevel::High {
        violations.push(PolicyViolation {
            rule_id: "P-RISK-001".to_string(),
            title: "Server risk score is high".to_string(),
            severity: PolicySeverity::High,
            description: format!(
                "Risk scorer classified this server as high risk. Reasons: {}",
                server.risk_score.reasons.join("; ")
            ),
            recommendation:
                "Review command, arguments, network destinations, and filesystem scope before enabling in production."
                    .to_string(),
        });
    }

    if server.capabilities.process_exec {
        violations.push(PolicyViolation {
            rule_id: "P-PROC-001".to_string(),
            title: "Server can execute subprocesses".to_string(),
            severity: PolicySeverity::High,
            description:
                "Process execution capability was inferred from configuration or known package behavior."
                    .to_string(),
            recommendation:
                "Restrict execution pathways, reduce privilege, and isolate runtime where possible."
                    .to_string(),
        });
    }

    if server.capabilities.filesystem.scope == FilesystemScope::Full
        && server.capabilities.network.enabled
    {
        violations.push(PolicyViolation {
            rule_id: "P-DATA-001".to_string(),
            title: "Full filesystem plus network egress".to_string(),
            severity: PolicySeverity::High,
            description:
                "This server can access broad local files and also send data over the network."
                    .to_string(),
            recommendation:
                "Constrain filesystem scope and review outbound endpoint needs before continued use."
                    .to_string(),
        });
    }

    if server.capabilities.network.enabled && !server.capabilities.secrets.is_empty() {
        violations.push(PolicyViolation {
            rule_id: "P-SECRET-001".to_string(),
            title: "Networked server uses secrets".to_string(),
            severity: PolicySeverity::Medium,
            description: format!(
                "Server uses secret-like keys ({}) while network access is enabled.",
                server.capabilities.secrets.join(", ")
            ),
            recommendation:
                "Keep only required secret keys configured and rotate credentials regularly."
                    .to_string(),
        });
    }

    if server.managed && server.sandbox.enabled {
        let coverage = sandbox_shim::classify_coverage(server);
        if coverage.level == SandboxCoverageLevel::Partial {
            violations.push(PolicyViolation {
                rule_id: "P-SBX-001".to_string(),
                title: "Sandbox coverage is partial".to_string(),
                severity: PolicySeverity::Medium,
                description: coverage.explanation,
                recommendation:
                    "Treat sandbox controls as soft mitigations and enforce stricter runtime isolation in Phase 3."
                        .to_string(),
            });
        }
    }

    violations.sort_by_key(|violation| severity_rank(violation.severity));
    violations.reverse();
    violations
}

pub fn highest_severity(violations: &[PolicyViolation]) -> Option<PolicySeverity> {
    violations
        .iter()
        .map(|violation| violation.severity)
        .max_by_key(|severity| severity_rank(*severity))
}

pub fn severity_label(severity: PolicySeverity) -> &'static str {
    match severity {
        PolicySeverity::Low => "low",
        PolicySeverity::Medium => "medium",
        PolicySeverity::High => "high",
    }
}

fn severity_rank(severity: PolicySeverity) -> u8 {
    match severity {
        PolicySeverity::Low => 1,
        PolicySeverity::Medium => 2,
        PolicySeverity::High => 3,
    }
}
