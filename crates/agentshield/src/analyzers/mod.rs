//! Semantic analyzer registry.

pub mod cloud_iac;
pub mod containers;
pub mod database;
pub mod exfil;
pub mod filesystem;
pub mod git;
pub mod network_secrets;
pub mod system;
pub mod tool_guard;

use crate::policy::Policy;
use crate::shell::normalizer::{NormalizedCommand, PipelineRelation, StructuralHazard};
use crate::types::{EvalContext, Finding, PackId};

/// Run all enabled semantic analyzers on a single normalized command.
pub fn analyze_command(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if policy.is_pack_enabled(PackId::CoreFilesystem) {
        filesystem::analyze(cmd, ctx, policy, findings);
    }
    if policy.is_pack_enabled(PackId::CoreGit) {
        git::analyze(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::Database) {
        database::analyze(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::Containers) {
        containers::analyze_containers(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::Kubernetes) {
        containers::analyze_kubernetes(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::CloudIac) {
        cloud_iac::analyze(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::NetworkSecrets) {
        network_secrets::analyze_command(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::System) {
        system::analyze_system(cmd, findings);
    }
    if policy.is_pack_enabled(PackId::SelfProtect) {
        system::analyze_self_protect(cmd, ctx, findings);
    }
    if policy.is_pack_enabled(PackId::ExfilSupplyChain) {
        exfil::analyze_command(cmd, ctx, policy, findings);
    }
}

pub fn analyze_pipeline(pipe: &PipelineRelation, policy: &Policy, findings: &mut Vec<Finding>) {
    if policy.is_pack_enabled(PackId::NetworkSecrets) {
        network_secrets::analyze_pipeline(pipe, findings);
    }
    if policy.is_pack_enabled(PackId::System) {
        system::analyze_system_pipeline(pipe, findings);
    }
    if policy.is_pack_enabled(PackId::ExfilSupplyChain) {
        exfil::analyze_pipeline(pipe, findings);
    }
}

pub fn analyze_hazards(hazards: &[StructuralHazard], policy: &Policy, findings: &mut Vec<Finding>) {
    if policy.is_pack_enabled(PackId::System) {
        system::analyze_structural_hazards(hazards, findings);
    }
}
