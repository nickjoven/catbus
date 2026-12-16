//! Warrant-aware context projection (`catbus.projection/v1`).
//!
//! Consumes a `ket.audit/v1` report (either via `ket dag audit --json` or a
//! saved `--audit-json` file) and deterministically compiles a clean,
//! prefix-stable working context partitioned into:
//!
//! 1. **Verified facts** (`standing == in`, `warrant == verified_*`)
//! 2. **Unverified working assumptions** (`standing == in`, `warrant == model_only | unverified | stale | failed`)
//! 3. **Context clashes** (`standing == contested` with unsettled/attacker witness refs)
//! 4. **Rewound / invalidated tombstones** (`standing == out` — 1-line reason only;
//!    the poisoned content payload is never inlined)
//! 5. **Evidence gaps** (`standing == unknown` with missing support parents)

use anyhow::{anyhow, Context, Result};
use ket_cas::{Cid, Store as CasStore};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

pub const PROJECTION_SCHEMA: &str = "catbus.projection/v1";

#[derive(Debug, Clone, Deserialize)]
pub struct AuditReportInput {
    pub schema: String,
    pub schema_version: u32,
    pub scope: String,
    pub roots: Vec<String>,
    pub policy: AuditPolicyInput,
    pub complete: bool,
    pub nodes: Vec<AuditNodeInput>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditPolicyInput {
    pub cid: String,
    pub schema: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditNodeInput {
    pub cid: String,
    pub output_cid: String,
    pub kind: String,
    pub agent: String,
    pub standing: String,
    pub warrant: String,
    #[serde(default)]
    pub support_out: Vec<String>,
    #[serde(default)]
    pub support_missing: Vec<String>,
    #[serde(default)]
    pub attackers: Vec<String>,
    #[serde(default)]
    pub attackers_in: Vec<String>,
    #[serde(default)]
    pub promoted_failures: Vec<String>,
    #[serde(default)]
    pub unsettled: Vec<String>,
    #[serde(default)]
    pub evaluations: Vec<AuditEvalInput>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditEvalInput {
    pub verifier_class: String,
    pub verifier_id: String,
    pub verdict: String,
    pub status: String,
    pub promoted: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectedItem {
    pub cid: String,
    pub output_cid: String,
    pub kind: String,
    pub agent: String,
    pub warrant: String,
    pub byte_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    pub verifiers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClashItem {
    pub cid: String,
    pub output_cid: String,
    pub agent: String,
    pub warrant: String,
    pub attackers: Vec<String>,
    pub unsettled: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewoundTombstone {
    pub cid: String,
    pub output_cid: String,
    pub agent: String,
    pub warrant: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GapItem {
    pub cid: String,
    pub output_cid: String,
    pub agent: String,
    pub support_missing: Vec<String>,
    pub unsettled: Vec<String>,
}

/// Content-addressed deterministic working-context projection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectionPacket {
    pub schema: String,
    pub schema_version: u32,
    pub scope: String,
    pub roots: Vec<String>,
    pub policy_cid: String,
    pub complete: bool,
    pub verified: Vec<ProjectedItem>,
    pub unverified: Vec<ProjectedItem>,
    pub clashes: Vec<ClashItem>,
    pub rewound: Vec<RewoundTombstone>,
    pub gaps: Vec<GapItem>,
}

impl ProjectionPacket {
    pub fn has_clashes(&self) -> bool {
        !self.clashes.is_empty()
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
}

pub fn parse_audit_json(bytes: &[u8]) -> Result<AuditReportInput> {
    let audit: AuditReportInput =
        serde_json::from_slice(bytes).context("parse ket.audit/v1 JSON")?;
    if audit.schema != "ket.audit/v1" || audit.schema_version != 1 {
        return Err(anyhow!(
            "unsupported audit schema: {} v{} (expected ket.audit/v1)",
            audit.schema,
            audit.schema_version
        ));
    }
    if audit.policy.schema != "ket.warrant-policy/v1" {
        return Err(anyhow!(
            "unsupported audit policy schema: {} (expected ket.warrant-policy/v1)",
            audit.policy.schema
        ));
    }
    Ok(audit)
}

#[allow(clippy::too_many_arguments)]
pub fn run_ket_audit(
    ket_bin: &str,
    ket_home: &Path,
    roots: &[String],
    all: bool,
    policy: &str,
    support: Option<&str>,
    required_context: Option<&str>,
) -> Result<AuditReportInput> {
    let mut cmd = Command::new(ket_bin);
    cmd.arg("--home")
        .arg(ket_home)
        .arg("--json")
        .arg("dag")
        .arg("audit")
        .arg("--policy")
        .arg(policy);
    if let Some(s) = support {
        cmd.arg("--support").arg(s);
    }
    if let Some(ctx) = required_context {
        cmd.arg("--required-context").arg(ctx);
    }
    if all {
        cmd.arg("--all");
    } else {
        if roots.is_empty() {
            return Err(anyhow!("provide root CID(s), --all, or --audit-json"));
        }
        cmd.args(roots);
    }

    let output = cmd
        .output()
        .with_context(|| format!("invoke {ket_bin} dag audit"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "{ket_bin} dag audit failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    parse_audit_json(&output.stdout)
}

fn bounded_preview(
    cas: &CasStore,
    output_cid: &str,
    max_inline_bytes: usize,
) -> (Option<usize>, Option<String>) {
    let cid = Cid::from(output_cid);
    let Ok(bytes) = cas.get(&cid) else {
        return (None, None);
    };
    let len = bytes.len();
    if len <= max_inline_bytes {
        if let Ok(text) = String::from_utf8(bytes) {
            return (Some(len), Some(text.trim().to_string()));
        }
    }
    (Some(len), None)
}

fn short_cid(cid: &str) -> &str {
    &cid[..12.min(cid.len())]
}

fn rewind_reason(node: &AuditNodeInput) -> String {
    let mut parts = Vec::new();
    if !node.promoted_failures.is_empty() {
        let mut summaries = Vec::new();
        for ev in &node.evaluations {
            if ev.promoted {
                summaries.push(format!(
                    "{}({}): {}",
                    ev.verifier_id,
                    ev.verifier_class,
                    if ev.summary.is_empty() {
                        "failed".to_string()
                    } else {
                        ev.summary.clone()
                    }
                ));
            }
        }
        if summaries.is_empty() {
            parts.push(format!(
                "promoted failure {}",
                node.promoted_failures
                    .iter()
                    .map(|c| short_cid(c))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        } else {
            parts.push(format!("failed verifier: {}", summaries.join("; ")));
        }
    }
    if !node.attackers_in.is_empty() {
        parts.push(format!(
            "refuted by {}",
            node.attackers_in
                .iter()
                .map(|c| short_cid(c))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if !node.support_out.is_empty() {
        parts.push(format!(
            "upstream invalidated: {}",
            node.support_out
                .iter()
                .map(|c| short_cid(c))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if parts.is_empty() {
        "invalidated under policy".to_string()
    } else {
        parts.join("; ")
    }
}

/// Build a deterministic `catbus.projection/v1` packet from a `ket.audit/v1` report.
pub fn build_projection(
    cas: &CasStore,
    audit: &AuditReportInput,
    max_inline_bytes: usize,
) -> Result<ProjectionPacket> {
    let mut nodes = audit.nodes.clone();
    // Deterministic CID order ensures prefix-stable prompt rendering.
    nodes.sort_by(|a, b| a.cid.cmp(&b.cid));

    let mut verified = Vec::new();
    let mut unverified = Vec::new();
    let mut clashes = Vec::new();
    let mut rewound = Vec::new();
    let mut gaps = Vec::new();

    for n in &nodes {
        match n.standing.as_str() {
            "in" => {
                let (byte_len, preview) = bounded_preview(cas, &n.output_cid, max_inline_bytes);
                let mut verifiers: Vec<String> = n
                    .evaluations
                    .iter()
                    .map(|e| {
                        format!(
                            "{}({}:{}:{})",
                            e.verifier_id, e.verifier_class, e.verdict, e.status
                        )
                    })
                    .collect();
                verifiers.sort();
                let item = ProjectedItem {
                    cid: n.cid.clone(),
                    output_cid: n.output_cid.clone(),
                    kind: n.kind.clone(),
                    agent: n.agent.clone(),
                    warrant: n.warrant.clone(),
                    byte_len,
                    preview,
                    verifiers,
                };
                if matches!(n.warrant.as_str(), "verified_mechanical" | "verified_human") {
                    verified.push(item);
                } else {
                    unverified.push(item);
                }
            }
            "contested" => {
                let (_, preview) = bounded_preview(cas, &n.output_cid, max_inline_bytes);
                clashes.push(ClashItem {
                    cid: n.cid.clone(),
                    output_cid: n.output_cid.clone(),
                    agent: n.agent.clone(),
                    warrant: n.warrant.clone(),
                    attackers: n.attackers.clone(),
                    unsettled: n.unsettled.clone(),
                    preview,
                });
            }
            "out" => {
                // Intentionally NEVER inline content of invalidated/poisoned nodes.
                rewound.push(RewoundTombstone {
                    cid: n.cid.clone(),
                    output_cid: n.output_cid.clone(),
                    agent: n.agent.clone(),
                    warrant: n.warrant.clone(),
                    reason: rewind_reason(n),
                });
            }
            "unknown" => {
                gaps.push(GapItem {
                    cid: n.cid.clone(),
                    output_cid: n.output_cid.clone(),
                    agent: n.agent.clone(),
                    support_missing: n.support_missing.clone(),
                    unsettled: n.unsettled.clone(),
                });
            }
            other => {
                return Err(anyhow!("unexpected node standing in audit: {other}"));
            }
        }
    }

    let mut roots = audit.roots.clone();
    roots.sort();
    roots.dedup();

    Ok(ProjectionPacket {
        schema: PROJECTION_SCHEMA.to_string(),
        schema_version: 1,
        scope: audit.scope.clone(),
        roots,
        policy_cid: audit.policy.cid.clone(),
        complete: audit.complete,
        verified,
        unverified,
        clashes,
        rewound,
        gaps,
    })
}

/// Render a deterministic, prefix-stable prompt block for downstream LLMs.
pub fn render_projection(p: &ProjectionPacket) -> String {
    let mut out = String::new();
    out.push_str("BEGIN CATBUS PROJECTION\n");
    out.push_str(&format!("schema: {}\n", p.schema));
    out.push_str(&format!("policy_cid: {}\n", p.policy_cid));
    out.push_str(&format!("scope: {} complete: {}\n", p.scope, p.complete));
    out.push_str(&format!(
        "counts: verified={} unverified={} clashes={} rewound={} gaps={}\n",
        p.verified.len(),
        p.unverified.len(),
        p.clashes.len(),
        p.rewound.len(),
        p.gaps.len()
    ));

    out.push_str("\n## VERIFIED FACTS (standing=in, warranted)\n");
    if p.verified.is_empty() {
        out.push_str("(none)\n");
    } else {
        for item in &p.verified {
            out.push_str(&format!(
                "- [{}] node={} blob={} agent={} kind={}",
                item.warrant,
                short_cid(&item.cid),
                short_cid(&item.output_cid),
                item.agent,
                item.kind
            ));
            if !item.verifiers.is_empty() {
                out.push_str(&format!(" verifiers=[{}]", item.verifiers.join(", ")));
            }
            out.push('\n');
            if let Some(preview) = &item.preview {
                for line in preview.lines() {
                    out.push_str(&format!("    {line}\n"));
                }
            } else if let Some(len) = item.byte_len {
                out.push_str(&format!(
                    "    (ref only: {} bytes; fetch via `ket get {}`)\n",
                    len, item.output_cid
                ));
            }
        }
    }

    out.push_str("\n## UNVERIFIED WORKING ASSUMPTIONS (standing=in, NOT verified — do not treat as ground truth)\n");
    if p.unverified.is_empty() {
        out.push_str("(none)\n");
    } else {
        for item in &p.unverified {
            out.push_str(&format!(
                "- [{}] node={} blob={} agent={} kind={}",
                item.warrant,
                short_cid(&item.cid),
                short_cid(&item.output_cid),
                item.agent,
                item.kind
            ));
            if !item.verifiers.is_empty() {
                out.push_str(&format!(" verifiers=[{}]", item.verifiers.join(", ")));
            }
            out.push('\n');
            if let Some(preview) = &item.preview {
                for line in preview.lines() {
                    out.push_str(&format!("    {line}\n"));
                }
            } else if let Some(len) = item.byte_len {
                out.push_str(&format!(
                    "    (ref only: {} bytes; fetch via `ket get {}`)\n",
                    len, item.output_cid
                ));
            }
        }
    }

    if !p.clashes.is_empty() {
        out.push_str(
            "\n## CONTEXT CLASHES (standing=contested — resolve before relying on these)\n",
        );
        for c in &p.clashes {
            out.push_str(&format!(
                "- [clash:{}] node={} blob={} agent={} attackers=[{}] unsettled=[{}]\n",
                c.warrant,
                short_cid(&c.cid),
                short_cid(&c.output_cid),
                c.agent,
                c.attackers
                    .iter()
                    .map(|x| short_cid(x))
                    .collect::<Vec<_>>()
                    .join(","),
                c.unsettled
                    .iter()
                    .map(|x| short_cid(x))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            if let Some(preview) = &c.preview {
                for line in preview.lines() {
                    out.push_str(&format!("    {line}\n"));
                }
            }
        }
    }

    if !p.rewound.is_empty() {
        out.push_str(
            "\n## REWOUND / INVALIDATED (standing=out — payloads dropped; do not reuse)\n",
        );
        for r in &p.rewound {
            out.push_str(&format!(
                "- [out:{}] node={} agent={} reason: {}\n",
                r.warrant,
                short_cid(&r.cid),
                r.agent,
                r.reason
            ));
        }
    }

    if !p.gaps.is_empty() {
        out.push_str("\n## EVIDENCE GAPS (standing=unknown — missing CAS support)\n");
        for g in &p.gaps {
            out.push_str(&format!(
                "- node={} agent={} missing=[{}]\n",
                short_cid(&g.cid),
                g.agent,
                g.support_missing
                    .iter()
                    .map(|x| short_cid(x))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
    }

    out.push_str("END CATBUS PROJECTION\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn projection_partitions_axes_and_never_inlines_poisoned_out_payload() {
        let dir = tempdir().unwrap();
        let cas = CasStore::init(&dir.path().join("cas")).unwrap();

        let verified_blob = cas.put(b"invariant: auth token uses Ed25519").unwrap();
        let model_blob = cas.put(b"hypothesis: cache TTL is 60s").unwrap();
        let poisoned_blob = cas
            .put(b"POISONED_SECRET_HALLUCINATION: delete production table")
            .unwrap();
        let clash_blob = cas.put(b"conflicting rate limit: 100/s vs 10/s").unwrap();

        let audit = AuditReportInput {
            schema: "ket.audit/v1".to_string(),
            schema_version: 1,
            scope: "store".to_string(),
            roots: vec![],
            policy: AuditPolicyInput {
                cid: "a".repeat(64),
                schema: "ket.warrant-policy/v1".to_string(),
            },
            complete: true,
            nodes: vec![
                AuditNodeInput {
                    cid: "1".repeat(64),
                    output_cid: verified_blob.as_str().to_string(),
                    kind: "reasoning".to_string(),
                    agent: "claude".to_string(),
                    standing: "in".to_string(),
                    warrant: "verified_mechanical".to_string(),
                    support_out: vec![],
                    support_missing: vec![],
                    attackers: vec![],
                    attackers_in: vec![],
                    promoted_failures: vec![],
                    unsettled: vec![],
                    evaluations: vec![AuditEvalInput {
                        verifier_class: "mechanical".to_string(),
                        verifier_id: "cargo-test".to_string(),
                        verdict: "pass".to_string(),
                        status: "fresh".to_string(),
                        promoted: false,
                        summary: "tests ok".to_string(),
                    }],
                },
                AuditNodeInput {
                    cid: "2".repeat(64),
                    output_cid: model_blob.as_str().to_string(),
                    kind: "reasoning".to_string(),
                    agent: "codex".to_string(),
                    standing: "in".to_string(),
                    warrant: "model_only".to_string(),
                    support_out: vec![],
                    support_missing: vec![],
                    attackers: vec![],
                    attackers_in: vec![],
                    promoted_failures: vec![],
                    unsettled: vec![],
                    evaluations: vec![],
                },
                AuditNodeInput {
                    cid: "3".repeat(64),
                    output_cid: poisoned_blob.as_str().to_string(),
                    kind: "reasoning".to_string(),
                    agent: "claude".to_string(),
                    standing: "out".to_string(),
                    warrant: "failed".to_string(),
                    support_out: vec![],
                    support_missing: vec![],
                    attackers: vec![],
                    attackers_in: vec![],
                    promoted_failures: vec!["8".repeat(64)],
                    unsettled: vec![],
                    evaluations: vec![AuditEvalInput {
                        verifier_class: "mechanical".to_string(),
                        verifier_id: "pytest".to_string(),
                        verdict: "fail".to_string(),
                        status: "fresh".to_string(),
                        promoted: true,
                        summary: "assertion failed".to_string(),
                    }],
                },
                AuditNodeInput {
                    cid: "4".repeat(64),
                    output_cid: clash_blob.as_str().to_string(),
                    kind: "reasoning".to_string(),
                    agent: "agy".to_string(),
                    standing: "contested".to_string(),
                    warrant: "unverified".to_string(),
                    support_out: vec![],
                    support_missing: vec![],
                    attackers: vec!["5".repeat(64)],
                    attackers_in: vec![],
                    promoted_failures: vec![],
                    unsettled: vec!["5".repeat(64)],
                    evaluations: vec![],
                },
            ],
        };

        let proj = build_projection(&cas, &audit, 4096).unwrap();
        assert_eq!(proj.verified.len(), 1);
        assert_eq!(proj.unverified.len(), 1);
        assert_eq!(proj.rewound.len(), 1);
        assert_eq!(proj.clashes.len(), 1);
        assert!(proj.has_clashes());

        let text = render_projection(&proj);
        assert!(text.contains("invariant: auth token uses Ed25519"));
        assert!(text.contains("hypothesis: cache TTL is 60s"));
        assert!(text.contains("CONTEXT CLASHES"));
        assert!(text.contains("REWOUND / INVALIDATED"));
        assert!(text.contains("pytest(mechanical): assertion failed"));
        // Poisoned payload must NEVER leak into the projected prompt or JSON!
        assert!(!text.contains("POISONED_SECRET_HALLUCINATION"));
        let json = String::from_utf8(proj.to_canonical_bytes().unwrap()).unwrap();
        assert!(!json.contains("POISONED_SECRET_HALLUCINATION"));

        // Prefix stability: running twice yields identical bytes.
        let proj2 = build_projection(&cas, &audit, 4096).unwrap();
        assert_eq!(
            proj.to_canonical_bytes().unwrap(),
            proj2.to_canonical_bytes().unwrap()
        );
        assert_eq!(text, render_projection(&proj2));
    }

    #[test]
    fn large_blobs_stay_references_only_above_inline_budget() {
        let dir = tempdir().unwrap();
        let cas = CasStore::init(&dir.path().join("cas")).unwrap();
        let big = vec![b'x'; 200];
        let big_cid = cas.put(&big).unwrap();

        let audit = AuditReportInput {
            schema: "ket.audit/v1".to_string(),
            schema_version: 1,
            scope: "store".to_string(),
            roots: vec![],
            policy: AuditPolicyInput {
                cid: "b".repeat(64),
                schema: "ket.warrant-policy/v1".to_string(),
            },
            complete: true,
            nodes: vec![AuditNodeInput {
                cid: "1".repeat(64),
                output_cid: big_cid.as_str().to_string(),
                kind: "code".to_string(),
                agent: "claude".to_string(),
                standing: "in".to_string(),
                warrant: "verified_mechanical".to_string(),
                support_out: vec![],
                support_missing: vec![],
                attackers: vec![],
                attackers_in: vec![],
                promoted_failures: vec![],
                unsettled: vec![],
                evaluations: vec![],
            }],
        };

        let proj = build_projection(&cas, &audit, 64).unwrap();
        assert_eq!(proj.verified[0].byte_len, Some(200));
        assert!(proj.verified[0].preview.is_none());
        let text = render_projection(&proj);
        assert!(text.contains("ref only: 200 bytes"));
    }
}
