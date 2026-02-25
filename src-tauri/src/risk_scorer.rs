use crate::manifest_store::{CapabilityProfile, FilesystemScope, RiskLevel, RiskScore};

pub fn score_capabilities(profile: &CapabilityProfile) -> RiskScore {
    let mut level = RiskLevel::Low;
    let mut reasons = Vec::new();

    if profile.process_exec {
        promote_to_high(&mut level);
        reasons.push("May execute subprocesses or shell commands".to_string());
    }

    if profile.network.enabled && profile.filesystem.scope == FilesystemScope::Full {
        promote_to_high(&mut level);
        reasons.push("Has both full filesystem access and outbound network access".to_string());
    }

    if profile
        .filesystem
        .paths
        .iter()
        .any(|path| path == "/" || path == "~" || path.starts_with("~/"))
    {
        promote_to_high(&mut level);
        reasons.push("Filesystem scope includes root/home path patterns".to_string());
    }

    if profile.network.enabled && !profile.data_sinks.is_empty() {
        promote_to_medium(&mut level);
        reasons.push(format!(
            "Sends data to external endpoint(s): {}",
            profile.data_sinks.join(", ")
        ));
    }

    if !profile.secrets.is_empty() {
        promote_to_medium(&mut level);
        reasons.push(format!(
            "Requires secret(s): {}",
            profile.secrets.join(", ")
        ));
    }

    if profile.network.enabled && profile.data_sinks.is_empty() {
        promote_to_medium(&mut level);
        reasons.push("Network access enabled (no explicit external sink detected)".to_string());
    }

    if profile.filesystem.scope == FilesystemScope::Project && !profile.network.enabled {
        reasons.push("Filesystem scope appears limited to project paths".to_string());
    }

    if profile.filesystem.scope == FilesystemScope::None && !profile.network.enabled {
        reasons.push("No filesystem or network capability detected from static config".to_string());
    }

    if reasons.is_empty() {
        reasons.push("No elevated capabilities detected by static analysis".to_string());
    }

    RiskScore { level, reasons }
}

fn promote_to_high(level: &mut RiskLevel) {
    *level = RiskLevel::High;
}

fn promote_to_medium(level: &mut RiskLevel) {
    if !matches!(*level, RiskLevel::High) {
        *level = RiskLevel::Medium;
    }
}
