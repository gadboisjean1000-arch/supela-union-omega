#![forbid(unsafe_code)]

//! Vérification indépendante du treillis borné, Π₀, non-amplification, exclusion IA et P02/P04.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofLevel {
    G0 = 0,
    G1 = 1,
    G2 = 2,
    G3 = 3,
    G4 = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthLevel {
    A0 = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GateLevel {
    Deny = 0,
    Quarantine = 1,
    AllowBounded = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeCode {
    DigestConcordant = 0,
    DigestDivergent = 1,
    SondeInexecutable = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatticeState {
    pub epistemic_tag: u8,
    pub proof: ProofLevel,
    pub auth: AuthLevel,
    pub gate: GateLevel,
}

impl LatticeState {
    pub fn meet(self, other: Self) -> Self {
        Self {
            epistemic_tag: self.epistemic_tag.min(other.epistemic_tag),
            proof: self.proof.min(other.proof),
            auth: self.auth.min(other.auth),
            gate: self.gate.min(other.gate),
        }
    }

    pub fn pi0(self) -> Self {
        Self {
            epistemic_tag: self.epistemic_tag,
            proof: self.proof,
            auth: AuthLevel::A0,
            gate: GateLevel::Deny,
        }
    }
}

pub fn enforce_non_amplification(auth: AuthLevel, proof: ProofLevel) -> AuthLevel {
    let min_val = (auth as u8).min(proof as u8);
    match min_val {
        0 => AuthLevel::A0,
        1 => AuthLevel::A1,
        2 => AuthLevel::A2,
        3 => AuthLevel::A3,
        _ => AuthLevel::A4,
    }
}

pub fn is_ai_role_forbidden(role: &str) -> bool {
    matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "ai" | "llm" | "agent" | "bot" | "model"
    )
}

pub fn scope_allows(grant_scope: &str, action_scope: &str) -> bool {
    let g = grant_scope.trim();
    let a = action_scope.trim();
    if g.is_empty() || a.is_empty() {
        return false;
    }
    if g.starts_with("local:") && a.starts_with("global:") {
        return false;
    }
    if g == a {
        return true;
    }
    if let Some(prefix) = g.strip_suffix("/*") {
        return a.starts_with(&format!("{}/", prefix));
    }
    a.starts_with(&format!("{}/", g))
}

pub fn verify_all_axioms() -> bool {
    let proofs = [
        ProofLevel::G0,
        ProofLevel::G1,
        ProofLevel::G2,
        ProofLevel::G3,
        ProofLevel::G4,
    ];
    let auths = [
        AuthLevel::A0,
        AuthLevel::A1,
        AuthLevel::A2,
        AuthLevel::A3,
        AuthLevel::A4,
    ];
    let gates = [
        GateLevel::Deny,
        GateLevel::Quarantine,
        GateLevel::AllowBounded,
    ];

    for ep in 0..5u8 {
        for &p in &proofs {
            for &a in &auths {
                for &g in &gates {
                    let s = LatticeState {
                        epistemic_tag: ep,
                        proof: p,
                        auth: a,
                        gate: g,
                    };
                    // Π₀ idempotence & preservation of epistemic/proof
                    let p1 = s.pi0();
                    let p2 = p1.pi0();
                    if p1 != p2
                        || p1.epistemic_tag != s.epistemic_tag
                        || p1.proof != s.proof
                        || p1.auth != AuthLevel::A0
                        || p1.gate != GateLevel::Deny
                    {
                        return false;
                    }
                    // Non-amplification A(C) <= Proof(C) and A(C) <= A(req)
                    let bounded = enforce_non_amplification(a, p);
                    if (bounded as u8) > (a as u8) || (bounded as u8) > (p as u8) {
                        return false;
                    }
                    // Fail-closed absorbing bottom on meet with Deny
                    let deny = LatticeState {
                        epistemic_tag: ep,
                        proof: ProofLevel::G4,
                        auth: AuthLevel::A4,
                        gate: GateLevel::Deny,
                    };
                    if s.meet(deny).gate != GateLevel::Deny {
                        return false;
                    }
                }
            }
        }
    }

    // 0_vide != 0_vert distinct exit codes
    if (ProbeCode::DigestConcordant as i32) != 0
        || (ProbeCode::DigestDivergent as i32) != 1
        || (ProbeCode::SondeInexecutable as i32) != 3
    {
        return false;
    }

    // AI governance role exclusion
    if !is_ai_role_forbidden("ai") || !is_ai_role_forbidden("LLM") || is_ai_role_forbidden("human")
    {
        return false;
    }

    // P04 local -> global escalation forbidden; sibling local allowed
    if scope_allows("local:sandbox", "global:prod")
        || scope_allows("local:sandbox", "local:other/x")
        || !scope_allows("local:sandbox", "local:sandbox/x")
    {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_rust_lattice_and_principles() {
        assert!(verify_all_axioms());
    }
}
