"""Fédération en lecture seule des 5 dépôts publics Supela, Zéro Absolu, workspace et SupelaGatekeeper."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .canonical import canonical_sha256
from .gatekeeper import SupelaGatekeeper
from .hypergraph import BHyperedge, RelationType, UnifiedEpistemicHypergraph
from .interaction_principles import (
    CANONICAL_INTERACTION_PRINCIPLES,
    INTERACTION_PRINCIPLES_SEAL,
    EpistemicClaimLevel,
    GovernanceRegistry,
    ProbeStatus,
    assert_interaction_principles_intact,
)
from .lattice import (
    AuthorityLevel,
    EpistemicStatus,
    OperationalGate,
    ProductLatticeState,
    ProofLatticeLevel,
    evaluate_conjunctive_gate,
    pi0_project,
    verify_lattice_and_heyting_axioms,
)
from .mmr_crypto import (
    MerkleMountainRange,
    build_consistency_proof,
    merkle_root_rfc6962,
    verify_consistency_proof,
    verify_goldilocks_state_polynomial,
)
from .noninterference import (
    audit_zero_absolu_ps1,
    compute_exact_pid,
    verify_zero_absolu_noninterference,
)


@dataclass(frozen=True)
class RepoSnapshotRef:
    """Référence en lecture seule d'un dépôt fédéré (aucune modification du dépôt scellé)."""

    repo_id: str
    full_name: str
    branch: str
    head_sha: str | None
    version: str | None
    bundle_sha256: str | None
    file_count: int | None
    probe_status: ProbeStatus
    claim_level: EpistemicClaimLevel
    role_in_union: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "full_name": self.full_name,
            "branch": self.branch,
            "head_sha": self.head_sha,
            "version": self.version,
            "bundle_sha256": self.bundle_sha256,
            "file_count": self.file_count,
            "probe_status": self.probe_status.name,
            "probe_exit_code": int(self.probe_status),
            "claim_level": self.claim_level.value,
            "role_in_union": self.role_in_union,
        }


# Captures réelles observées le 2026-12-18 (aucun dépôt scellé modifié)
SEALED_PUBLIC_REPOS_20261218: tuple[RepoSnapshotRef, ...] = (
    RepoSnapshotRef(
        repo_id="K3",
        full_name="gadboisjean1000-arch/Supela-K3-Omega",
        branch="main",
        head_sha="f186f7d3dcbe12ba329bbad4489d516449e0981c",
        version="1.1.0",
        bundle_sha256=None,
        file_count=None,
        probe_status=ProbeStatus.DIGEST_CONCORDANT,
        claim_level=EpistemicClaimLevel.DECLARATIF,
        role_in_union="GDS = <D,O,A,gamma>, VR-Fractal-Omega, OPA 13/13, Cosign v3",
    ),
    RepoSnapshotRef(
        repo_id="OMEGA",
        full_name="gadboisjean1000-arch/omega-zero-4d",
        branch="main",
        head_sha="f05342bc15ecde3ff1093e5c82651904d163d951",
        version="1.1.0",
        bundle_sha256=None,
        file_count=None,
        probe_status=ProbeStatus.DIGEST_CONCORDANT,
        claim_level=EpistemicClaimLevel.DECLARATIF,
        role_in_union="Pi0, 7 statuts du Manque, 4D, MAT-00..08, Rust Guard-Kernel, OPA 31/31",
    ),
    RepoSnapshotRef(
        repo_id="CTO",
        full_name="gadboisjean1000-arch/supela-cto-kernel",
        branch="main",
        head_sha="0863f568c7cec0ca66308b4ed3343762d2045d51",
        version="1.15.0",
        bundle_sha256="7034a962499f0709e9afcd61dc353c2d85cf364a32bc2bb2798f4066596a8100",
        file_count=77,
        probe_status=ProbeStatus.DIGEST_CONCORDANT,
        claim_level=EpistemicClaimLevel.DECLARATIF,
        role_in_union="CTO-01..17, Emergence relationnelle, anti-AI/anti-Sybil, EaaS, STARK/FRI",
    ),
    RepoSnapshotRef(
        repo_id="EG",
        full_name="gadboisjean1000-arch/supela-epistemic-graph",
        branch="main",
        head_sha="4b9f9ae7d71acd3fecbd6df299694fb16a4a4b2c",
        version="0.1.0-draft",
        bundle_sha256="d67582131255ddb738f5dc9e9ec71833109c1d5b636a1da12250aee2f6bd5b42",
        file_count=17,
        probe_status=ProbeStatus.DIGEST_CONCORDANT,
        claim_level=EpistemicClaimLevel.DECLARATIF,
        role_in_union="B-hypergraphe CE-001/002, mutation CR-01..05, ancrage ORCID/Zenodo",
    ),
    RepoSnapshotRef(
        repo_id="AIMS",
        full_name="gadboisjean1000-arch/supela-aims-audit",
        branch="main",
        head_sha="ef37ca39981ed040cbb28c7e0d3cc7a9ab95f439",
        version="0.6.3-draft",
        bundle_sha256="7ad2770a981d9ce3491dff530935c93e1416f5428b2da4dee6c0d234e5975db3",
        file_count=120,
        probe_status=ProbeStatus.DIGEST_CONCORDANT,
        claim_level=EpistemicClaimLevel.DECLARATIF,
        role_in_union="AUTH-01/02 non-amplification, PKI 3 niveaux P-256, RFC 3161, DRAFT_CANDIDATE_UNRATIFIED",
    ),
    RepoSnapshotRef(
        repo_id="WS",
        full_name="gadboisjean1000-arch/supela-k3-workspace",
        branch="unknown",
        head_sha=None,
        version=None,
        bundle_sha256=None,
        file_count=None,
        probe_status=ProbeStatus.SONDE_INEXECUTABLE,
        claim_level=EpistemicClaimLevel.SONDE_INEXECUTABLE,
        role_in_union="Depot prive hors-projet (HTTP 403) — 0_vide != 0_vert, jamais faux-vert",
    ),
)


class SupelaUnionFederator:
    """Construit l'enveloppe canonique supela-union-envelope/v1 sans modifier les dépôts scellés."""

    def __init__(self) -> None:
        self.seal = assert_interaction_principles_intact(CANONICAL_INTERACTION_PRINCIPLES)

    def _run_gatekeeper_self_probe(self) -> dict[str, Any]:
        reg = GovernanceRegistry(require_attested_governance=True)
        reg.register_principal("human-root", "human", "fp-root-01", attested_by=None)
        reg.register_principal("human-issuer", "human", "fp-issuer-01", attested_by="human-root")
        reg.register_principal("human-op", "human", "fp-op-01", attested_by="human-root")
        reg.register_principal("human-verifier", "human", "fp-ver-01", attested_by="human-root")

        gk = SupelaGatekeeper(reg, b"supela-union-self-probe-key-2026")
        grant = gk.issue_grant(
            grant_id="grant-local-probe-01",
            principal_id="human-op",
            issuer_id="human-issuer",
            scope="local:sandbox",
            rights={"read", "verify"},
            issued_at_utc=1_797_600_000,
            expires_at_utc=1_797_603_600,
            authority_level=AuthorityLevel.A2_LOCAL_OP,
            proof_level=ProofLatticeLevel.G2_TESTE_LOCAL,
        )
        d_ok = gk.evaluate(
            grant=grant,
            principal_id="human-op",
            action_scope="local:sandbox/check",
            required_rights={"read"},
            now_utc=1_797_600_100,
        )
        d_exp = gk.evaluate(
            grant=grant,
            principal_id="human-op",
            action_scope="local:sandbox/check",
            required_rights={"read"},
            now_utc=1_797_603_601,
        )
        # Re-vérifie avec une horloge monotone croissante (test P04 sans bloquer flux frère)
        d_esc = gk.evaluate(
            grant=grant,
            principal_id="human-op",
            action_scope="global:prod",
            required_rights={"read"},
            now_utc=1_797_603_602,
        )
        grant_sibling = gk.issue_grant(
            grant_id="grant-local-probe-02",
            principal_id="human-op",
            issuer_id="human-issuer",
            scope="local:sibling",
            rights={"read"},
            issued_at_utc=1_797_600_000,
            expires_at_utc=1_797_610_000,
        )
        d_sib = gk.evaluate(
            grant=grant_sibling,
            principal_id="human-op",
            action_scope="local:sibling/item",
            required_rights={"read"},
            now_utc=1_797_603_603,
        )
        return {
            "p02_valid_allowed": d_ok.allowed,
            "p02_expired_denied": (not d_exp.allowed) and d_exp.reason == "DENY:GRANT_EXPIRED",
            "p04_escalation_denied": (not d_esc.allowed)
            and d_esc.reason == "DENY:LOCAL_TO_GLOBAL_ESCALATION_FORBIDDEN",
            "p04_sibling_unblocked": d_sib.allowed,
            "audit_chain_valid": gk.verify_audit_chain(),
            "gatekeeper_mmr_root": gk.mmr_root(),
        }

    def build_envelope(
        self,
        *,
        ps1_text: str,
        generated_utc: str = "2026-12-18T00:00:00Z",
    ) -> dict[str, Any]:
        """Construit et scelle l'enveloppe canonique supela-union-envelope/v1."""
        lattice_report = verify_lattice_and_heyting_axioms()
        ni_report = verify_zero_absolu_noninterference(
            payloads=["alpha", "Réponse ClawHub filtrée (non corrélable)"],
            contexts=[
                {"UserId": "JF-LOCAL", "SystemTag": "SUPELA-K3-OMEGA"},
                {"UserId": "OTHER-USER", "SystemTag": "ALT-NODE"},
            ],
            timestamps=["2026-12-18T00:00:00Z", "2026-12-19T23:59:59Z"],
        )
        ps1_report = audit_zero_absolu_ps1(ps1_text)

        # Démonstration XOR pure synergie (CTO-11)
        xor_dist = {
            ("0", "0", "0"): 0.25,
            ("0", "1", "1"): 0.25,
            ("1", "0", "1"): 0.25,
            ("1", "1", "0"): 0.25,
        }
        pid_xor = compute_exact_pid(xor_dist, conditions={"env": "supela-union-v1", "task": "xor"})

        # Démonstration hypergraphe + émergence relationnelle + anti-cycle
        hg = UnifiedEpistemicHypergraph()
        hg.add_node("A", origin_ids=("src_a",))
        hg.add_node("B", origin_ids=("src_b",))
        hg.add_node("CYC_1")
        hg.add_node("CYC_2")
        hg.add_edge(BHyperedge("e1", RelationType.JUSTIFICATION, ("CYC_1",), "CYC_2"))
        hg.add_edge(BHyperedge("e2", RelationType.JUSTIFICATION, ("CYC_2",), "CYC_1"))
        cycle_eval = hg.evaluate_eaas_cycles_and_invalidations()
        emergence = hg.evaluate_relational_emergence(
            "A",
            "B",
            "REL_AB",
            obs_a=("x",),
            obs_b=("y",),
            obs_ab=("x", "y", "z_emergent"),
            conditions_a={"c": "same"},
            conditions_b={"c": "same"},
            conditions_r={"c": "same"},
        )

        # Sonde Gatekeeper P02/P04
        gk_report = self._run_gatekeeper_self_probe()

        # Commutativité des foncteurs avec Π₀ (aucun foncteur ne contourne Π₀)
        active_state = ProductLatticeState(
            EpistemicStatus.HYPOTHETICAL,
            ProofLatticeLevel.G3_REPRODUIT_CROISE,
            AuthorityLevel.A3_SCOPED_REVIEW,
            OperationalGate.ALLOW_BOUNDED,
        )
        pi0_state = pi0_project(active_state)
        conj_under_pi0 = evaluate_conjunctive_gate([active_state, pi0_state])
        functor_pi0_commutes = (
            conj_under_pi0.gate == OperationalGate.DENY
            and conj_under_pi0.authority == AuthorityLevel.A0_NONE
            and conj_under_pi0.epistemic == active_state.epistemic
        )

        # MMR unifié + preuve de consistance RFC 6962
        mmr = MerkleMountainRange()
        rfc_leaves: list[bytes] = []
        for repo in SEALED_PUBLIC_REPOS_20261218:
            d = repo.to_dict()
            mmr.append(d)
            rfc_leaves.append(canonical_sha256(d).encode("ascii"))

        first_size = 3
        c_proof = build_consistency_proof(rfc_leaves, first_size)
        rfc_consistent = verify_consistency_proof(
            first_size,
            len(rfc_leaves),
            merkle_root_rfc6962(rfc_leaves[:first_size]),
            merkle_root_rfc6962(rfc_leaves),
            c_proof,
        )

        # Engagement polynomial Goldilocks sur les empreintes tronquées 64 bits des feuilles
        goldilocks_vals = [int(h[:16], 16) for h in [lb.decode("ascii") for lb in rfc_leaves]]
        goldilocks_report = verify_goldilocks_state_polynomial(goldilocks_vals, num_queries=8)

        truth_table: list[dict[str, str]] = [
            {
                "dimension": "Principes d'interaction canoniques (IP-01..IP-20)",
                "etat_declare": "20 principes verbatim scellés",
                "etat_observe": f"seal={self.seal[:16]}...",
                "etat_prouve": "SHA-256 vérifié (testé)",
                "decision": EpistemicClaimLevel.PROUVE_MECANIQUEMENT.value,
            },
            {
                "dimension": "Treillis produit, implication de Heyting & Π₀",
                "etat_declare": "Fail-closed algébrique et Π₀² = Π₀",
                "etat_observe": f"cardinality={lattice_report['product_cardinality']}",
                "etat_prouve": f"all_axioms={lattice_report['all_axioms_verified']}",
                "decision": EpistemicClaimLevel.PROUVE_MECANIQUEMENT.value
                if lattice_report["all_axioms_verified"]
                else EpistemicClaimLevel.NON_ETABLI.value,
            },
            {
                "dimension": "SupelaGatekeeper (P02 & P04)",
                "etat_declare": "Portée, expiration, journalisation, non-escalade sans blocage frère",
                "etat_observe": f"mmr={gk_report['gatekeeper_mmr_root'][:16]}...",
                "etat_prouve": str(gk_report),
                "decision": EpistemicClaimLevel.PROUVE_MECANIQUEMENT.value
                if all(
                    (
                        gk_report["p02_valid_allowed"],
                        gk_report["p02_expired_denied"],
                        gk_report["p04_escalation_denied"],
                        gk_report["p04_sibling_unblocked"],
                        gk_report["audit_chain_valid"],
                    )
                )
                else EpistemicClaimLevel.NON_ETABLI.value,
            },
            {
                "dimension": "Zéro Absolu (audit statique + non-interférence modèle)",
                "etat_declare": "Receive-only, zéro DNS sortant, fail-closed tous domaines",
                "etat_observe": f"violations={ps1_report['violations']}, I={ni_report['mutual_information_u_eout_bits']}",
                "etat_prouve": f"static_ok={ps1_report['passed']}, runtime_windows=NON_EXECUTE",
                "decision": EpistemicClaimLevel.PROUVE_MECANIQUEMENT.value
                if ps1_report["passed"] and ni_report["non_interference_holds"]
                else EpistemicClaimLevel.NON_ETABLI.value,
            },
            {
                "dimension": "Dépôt privé supela-k3-workspace",
                "etat_declare": "Dépôt privé mentionné",
                "etat_observe": "HTTP 403 (non attaché au projet)",
                "etat_prouve": "Aucune sonde exécutable",
                "decision": EpistemicClaimLevel.SONDE_INEXECUTABLE.value,
            },
            {
                "dimension": "Document Maître confidentiel & Supela_Audit_Preuves_2026-12-14.md",
                "etat_declare": "Mentionnés dans les échanges externes",
                "etat_observe": "NON_OBSERVE_HORS_VM",
                "etat_prouve": "Aucun contenu inspecté",
                "decision": EpistemicClaimLevel.INSUFFICIENT_EVIDENCE.value,
            },
            {
                "dimension": "Exécution Windows native de tools/zero-absolu.ps1 & certification ISO/IEC",
                "etat_declare": "Cible Windows / alignement préparatoire P01-P12",
                "etat_observe": "VM Linux sans PowerShell Windows ni auditeur externe",
                "etat_prouve": "Non exécuté / non certifié",
                "decision": EpistemicClaimLevel.NON_ETABLI.value,
            },
        ]

        body: dict[str, Any] = {
            "schema_version": "supela-union-envelope/v1",
            "generated_utc": generated_utc,
            "union_version": "1.0.0",
            "interaction_principles_seal": self.seal,
            "interaction_principles_count": len(CANONICAL_INTERACTION_PRINCIPLES),
            "federated_repos": [r.to_dict() for r in SEALED_PUBLIC_REPOS_20261218],
            "external_unobserved_refs": [
                {
                    "ref": "Document Maître (confidentiel)",
                    "status": EpistemicClaimLevel.INSUFFICIENT_EVIDENCE.value,
                    "reason": "NON_OBSERVE_HORS_VM",
                },
                {
                    "ref": "Supela_Audit_Preuves_2026-12-14.md (session 8cfb156e-...)",
                    "status": EpistemicClaimLevel.INSUFFICIENT_EVIDENCE.value,
                    "reason": "NON_OBSERVE_HORS_VM",
                },
            ],
            "verification_summary": {
                "lattice_heyting": lattice_report,
                "functor_pi0_commutes": functor_pi0_commutes,
                "zero_absolu_noninterference": ni_report,
                "zero_absolu_ps1_static_audit": ps1_report,
                "pid_xor_synergy": pid_xor,
                "hypergraph_cycle_check": cycle_eval,
                "relational_emergence_demo": emergence,
                "gatekeeper_p02_p04_probe": gk_report,
                "unified_mmr_root": mmr.root(),
                "unified_mmr_size": mmr.size,
                "rfc6962_root": merkle_root_rfc6962(rfc_leaves),
                "rfc6962_consistency_verified": rfc_consistent,
                "goldilocks_fp_check": goldilocks_report,
            },
            "truth_table": truth_table,
            "self_certification_forbidden": True,
            "independence_attested": False,
            "establishes_truth": False,
            "human_arbitration_required": True,
        }
        body["envelope_sha256"] = canonical_sha256(body)
        return body
