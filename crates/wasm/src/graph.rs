//! Live Wiz-style security graph model for the surrounding cloud environment.

use crate::types::{AttackPath, GraphEdge, GraphNode, SecurityGraph};
use attest::posture::{IamPrivilege, NetworkExposure, PostureClaims};

pub fn build_security_graph(
    claims: &PostureClaims,
    pcr0_hex: &str,
    last_decision: Option<&str>,
    last_scope: Option<&str>,
    threat_model_r1: bool,
) -> SecurityGraph {
    let pub_net = claims.network_exposure == NetworkExposure::Public;
    let int_net = claims.network_exposure == NetworkExposure::Internal;
    let risky_ports = claims.high_risk_ports();
    let legs = claims.toxic_legs();
    let kev_count = claims.kev_count();
    let crit_kev = legs.critical_kev;
    let admin = claims.iam_privilege == IamPrivilege::Admin;
    let broad = claims.iam_privilege == IamPrivilege::Broad;

    let net_status = if pub_net {
        "danger"
    } else if int_net {
        "warn"
    } else {
        "ok"
    };
    let kev_status = if crit_kev {
        "danger"
    } else if claims.vulnerabilities.is_empty() {
        "ok"
    } else {
        "warn"
    };
    let iam_status = if admin {
        "danger"
    } else if broad {
        "warn"
    } else {
        "ok"
    };

    let pcr_short = if pcr0_hex.len() >= 12 {
        format!("{}...", &pcr0_hex[..12])
    } else {
        pcr0_hex.to_string()
    };
    let enclave_status = match last_decision {
        Some("release") => "ok",
        Some("release-scoped") => "warn",
        Some("defer") | Some("refuse") | Some("revoke") => "blocked",
        _ => "neutral",
    };

    let nodes = vec![
        GraphNode {
            id: "internet".into(),
            label: "Internet / Attacker".into(),
            subtitle: if pub_net {
                "Reachable from internet".into()
            } else {
                "No public ingress".into()
            },
            kind: "external".into(),
            status: if pub_net {
                "danger".into()
            } else {
                "muted".into()
            },
            x: 95.0,
            y: 190.0,
        },
        GraphNode {
            id: "sg".into(),
            label: "Security Group".into(),
            subtitle: format!(
                "{} exposure | ports {:?}",
                claims.network_exposure.as_cbor_str(),
                claims.open_ports
            ),
            kind: "network".into(),
            status: net_status.to_string(),
            x: 295.0,
            y: 85.0,
        },
        GraphNode {
            id: "kev".into(),
            label: "Host Vulnerabilities".into(),
            subtitle: format!(
                "{} KEV / {} CVEs (max CVSS {:.1})",
                kev_count,
                claims.vulnerabilities.len(),
                claims.max_cvss()
            ),
            kind: "vuln".into(),
            status: kev_status.to_string(),
            x: 295.0,
            y: 295.0,
        },
        GraphNode {
            id: "host".into(),
            label: "Parent Host VM (untrusted)".into(),
            subtitle: format!(
                "kernel PCR1 measured | egress: {}",
                if claims.unencrypted_egress {
                    "open"
                } else {
                    "restricted"
                }
            ),
            kind: "host".into(),
            status: if pub_net && crit_kev {
                "danger".into()
            } else {
                "warn".into()
            },
            x: 490.0,
            y: 190.0,
        },
        GraphNode {
            id: "iam".into(),
            label: "Host IAM Role".into(),
            subtitle: format!(
                "{} privilege (PCR3 bound)",
                claims.iam_privilege.as_cbor_str()
            ),
            kind: "identity".into(),
            status: iam_status.to_string(),
            x: 690.0,
            y: 85.0,
        },
        GraphNode {
            id: "vault".into(),
            label: "Dataset Vault (ciphertext)".into(),
            subtitle: "AES-256-GCM encrypted data".into(),
            kind: "data".into(),
            status: "ok".into(),
            x: 690.0,
            y: 295.0,
        },
        GraphNode {
            id: "enclave".into(),
            label: "Nitro Enclave (TEE)".into(),
            subtitle: format!(
                "PCR0 {} | scope: {}",
                pcr_short,
                last_scope.unwrap_or("no key")
            ),
            kind: "enclave".into(),
            status: enclave_status.to_string(),
            x: 690.0,
            y: 448.0,
        },
        GraphNode {
            id: "broker".into(),
            label: "Trust Broker + KMS".into(),
            subtitle: if threat_model_r1 {
                "R1: context-aware policy"
            } else {
                "R2: quote-only fallback"
            }
            .to_string(),
            kind: "broker".into(),
            status: "ok".into(),
            x: 270.0,
            y: 445.0,
        },
    ];

    let key_edge_status = match last_decision {
        Some("release") => "ok",
        Some("release-scoped") => "warn",
        Some(_) => "blocked",
        None => "neutral",
    };
    let key_label = match (last_decision, last_scope) {
        (Some("release"), _) => "DEK FullRaw",
        (Some("release-scoped"), _) => "DEK AggregateOnly",
        (Some("defer"), _) => "No key (deferred)",
        (Some("refuse"), _) => "No key (refused)",
        (Some("revoke"), _) => "Session revoked",
        _ => "Key: none yet",
    };

    let edges = vec![
        GraphEdge {
            id: "e1".into(),
            from: "internet".into(),
            to: "sg".into(),
            label: if pub_net {
                "Ingress open".into()
            } else {
                "Blocked by SG".into()
            },
            status: if pub_net {
                "danger".into()
            } else {
                "ok".into()
            },
        },
        GraphEdge {
            id: "e2".into(),
            from: "sg".into(),
            to: "host".into(),
            label: format!("ports: {}", risky_ports.len()),
            status: if pub_net && !risky_ports.is_empty() {
                "danger".into()
            } else if pub_net {
                "warn".into()
            } else {
                "muted".into()
            },
        },
        GraphEdge {
            id: "e3".into(),
            from: "kev".into(),
            to: "host".into(),
            label: "Exploit target".into(),
            status: kev_status.to_string(),
        },
        GraphEdge {
            id: "e4".into(),
            from: "host".into(),
            to: "iam".into(),
            label: "Assumes role".into(),
            status: if admin || broad {
                "warn".into()
            } else {
                "ok".into()
            },
        },
        GraphEdge {
            id: "e5".into(),
            from: "iam".into(),
            to: "vault".into(),
            label: if admin {
                "Admin blast radius".into()
            } else {
                "Scoped IAM".into()
            },
            status: if admin {
                "danger".into()
            } else if broad {
                "warn".into()
            } else {
                "muted".into()
            },
        },
        GraphEdge {
            id: "e6".into(),
            from: "host".into(),
            to: "enclave".into(),
            label: "CPU isolation".into(),
            status: "isolation".into(),
        },
        GraphEdge {
            id: "e7".into(),
            from: "broker".into(),
            to: "enclave".into(),
            label: key_label.to_string(),
            status: key_edge_status.to_string(),
        },
    ];

    let mut attack_paths = Vec::new();
    if legs.internet_exposed && legs.critical_kev && legs.admin_iam {
        attack_paths.push(AttackPath {
            id: "ap-toxic".into(),
            name: "Toxic combination: full 3-leg attack path".into(),
            severity: "critical".into(),
            active: true,
            hops: vec!["internet".into(), "sg".into(), "host".into(), "iam".into(), "vault".into()],
            description: "Internet reachability + known-exploited critical CVE + admin IAM creates a concrete remote-to-blast-radius path through the parent host. Enclave quote alone is blind to it.".into(),
        });
    } else {
        if pub_net && crit_kev {
            attack_paths.push(AttackPath {
                id: "ap-kev-pub".into(), name: "Internet-exposed critical KEV path".into(), severity: "high".into(), active: true,
                hops: vec!["internet".into(), "sg".into(), "host".into()],
                description: "Host is reachable from internet and runs a known-exploited critical vulnerability — remote compromise risk around the enclave is high.".into(),
            });
        }
        if pub_net && admin {
            attack_paths.push(AttackPath {
                id: "ap-admin-pub".into(), name: "Public exposure + over-privileged IAM".into(), severity: "high".into(), active: true,
                hops: vec!["internet".into(), "sg".into(), "host".into(), "iam".into(), "vault".into()],
                description: "Internet-exposed parent VM holds an admin IAM role: host compromise yields broad control-plane blast radius.".into(),
            });
        }
    }

    let summary = if !threat_model_r1 {
        "Threat model R2: posture graph is shown for illustration, but broker ignores it and gates on quote-only policy.".to_string()
    } else if attack_paths.is_empty() {
        "No full toxic-combination attack path active under current posture knobs.".to_string()
    } else {
        format!(
            "{} active environmental attack path(s) detected in security graph.",
            attack_paths.iter().filter(|p| p.active).count()
        )
    };

    SecurityGraph {
        nodes,
        edges,
        attack_paths,
        summary,
    }
}
