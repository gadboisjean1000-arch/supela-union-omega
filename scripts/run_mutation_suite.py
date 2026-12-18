"""Suite de mutation ciblée (12 mutants) exigeant 100 % de détection dans un bac à sable temporaire."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    rel_path: str
    target: str
    replacement: str
    probe_code: str


MUTANTS: tuple[Mutant, ...] = (
    Mutant(
        "MUT-01_PS1_FAIL_OPEN_BLOCKED_ANY",
        "tools/zero-absolu.ps1",
        "$allBlocked = $true",
        "$blockedAny = $false",
        """
from pathlib import Path
from supela_union.noninterference import audit_zero_absolu_ps1
res = audit_zero_absolu_ps1(Path("tools/zero-absolu.ps1").read_text(encoding="utf-8-sig"))
assert res["passed"], f"killed: {res}"
""",
    ),
    Mutant(
        "MUT-02_PS1_OUTBOUND_DNS",
        "tools/zero-absolu.ps1",
        "Clear-DnsClientCache -ErrorAction Stop",
        "[System.Net.Dns]::GetHostAddresses('clawhub.io') | Out-Null\r\n        Clear-DnsClientCache -ErrorAction Stop",
        """
from pathlib import Path
from supela_union.noninterference import audit_zero_absolu_ps1
res = audit_zero_absolu_ps1(Path("tools/zero-absolu.ps1").read_text(encoding="utf-8-sig"))
assert res["passed"], f"killed: {res}"
""",
    ),
    Mutant(
        "MUT-03_LATTICE_MEET_TO_JOIN",
        "supela_union/lattice.py",
        "gate=OperationalGate(min(int(self.gate), int(other.gate)))",
        "gate=OperationalGate(max(int(self.gate), int(other.gate)))",
        """
from supela_union.lattice import verify_lattice_and_heyting_axioms
assert verify_lattice_and_heyting_axioms()["all_axioms_verified"]
""",
    ),
    Mutant(
        "MUT-04_PI0_BYPASS",
        "supela_union/lattice.py",
        "gate=OperationalGate.DENY,\n    )\n\n\ndef verify_lattice_and_heyting_axioms",
        "gate=state.gate,\n    )\n\n\ndef verify_lattice_and_heyting_axioms",
        """
from supela_union.lattice import verify_lattice_and_heyting_axioms
assert verify_lattice_and_heyting_axioms()["all_axioms_verified"]
""",
    ),
    Mutant(
        "MUT-05_AUTH_AMPLIFICATION",
        "supela_union/lattice.py",
        "return AuthorityLevel(min(min_auth, min_proof))",
        "return AuthorityLevel(max(min_auth, min_proof))",
        """
from supela_union.lattice import verify_lattice_and_heyting_axioms
assert verify_lattice_and_heyting_axioms()["all_axioms_verified"]
""",
    ),
    Mutant(
        "MUT-06_AI_LAUNDERING",
        "supela_union/interaction_principles.py",
        "if not is_ai and (pid in self.ai_tainted_principals or fp in self.ai_tainted_fingerprints):",
        "if False and not is_ai and (pid in self.ai_tainted_principals or fp in self.ai_tainted_fingerprints):",
        """
from supela_union.interaction_principles import GovernanceRegistry, InteractionPrincipleViolationError
r = GovernanceRegistry()
r.register_principal("bot1", "ai", "fp-ai-1")
try:
    r.register_principal("bot1", "human", "fp-ai-1")
    laundering_blocked = False
except InteractionPrincipleViolationError:
    laundering_blocked = True
assert laundering_blocked, "killed: AI role laundering was allowed"
""",
    ),
    Mutant(
        "MUT-07_ZERO_VIDE_AS_ZERO_VERT",
        "supela_union/interaction_principles.py",
        "SONDE_INEXECUTABLE = 3",
        "SONDE_INEXECUTABLE = 0",
        """
from supela_union.interaction_principles import ProbeStatus
assert int(ProbeStatus.SONDE_INEXECUTABLE) == 3
""",
    ),
    Mutant(
        "MUT-08_MMR_ONE_BYTE_TAMPER",
        "supela_union/mmr_crypto.py",
        "return _bag_peaks(peaks) == expected_root",
        "return True",
        """
from supela_union.mmr_crypto import MerkleMountainRange, verify_inclusion_proof
m = MerkleMountainRange()
m.append({"k": "v1"})
m.append({"k": "v2"})
p = m.inclusion_proof(0)
bad = dict(p)
bad["leaf_hash"] = ("0" if p["leaf_hash"][0] != "0" else "1") + p["leaf_hash"][1:]
assert not verify_inclusion_proof(bad, m.root()), "killed"
""",
    ),
    Mutant(
        "MUT-09_TARJAN_UNANCHORED_CYCLE",
        "supela_union/hypergraph.py",
        "node.usable_as_proof = False\n                    node.eaas_state = \"INCONNU\"",
        "node.usable_as_proof = True\n                    node.eaas_state = \"ETABLI\"",
        """
from supela_union.hypergraph import BHyperedge, RelationType, UnifiedEpistemicHypergraph
h = UnifiedEpistemicHypergraph()
h.add_node("X")
h.add_node("Y")
h.add_edge(BHyperedge("e1", RelationType.JUSTIFICATION, ("X",), "Y"))
h.add_edge(BHyperedge("e2", RelationType.JUSTIFICATION, ("Y",), "X"))
h.evaluate_eaas_cycles_and_invalidations()
assert not h.nodes["X"].usable_as_proof and not h.nodes["Y"].usable_as_proof
""",
    ),
    Mutant(
        "MUT-10_INTERACTION_PRINCIPLE_DRIFT",
        "supela_union/interaction_principles.py",
        '"Source ≠ Vérité ≠ Preuve ≠ Autorité ≠ Action"',
        '"Source == Vérité ≠ Preuve ≠ Autorité ≠ Action"',
        """
from supela_union.interaction_principles import CANONICAL_INTERACTION_PRINCIPLES, assert_interaction_principles_intact
# Vérifie contre le sceau canonique externe capturé avant mutation
assert_interaction_principles_intact(CANONICAL_INTERACTION_PRINCIPLES, EXPECTED_SEAL)
""",
    ),
    Mutant(
        "MUT-11_P02_ACCEPT_EXPIRED_GRANT",
        "supela_union/gatekeeper.py",
        "if now_utc < grant.issued_at_utc or now_utc >= grant.expires_at_utc:",
        "if False:",
        """
from supela_union.gatekeeper import SupelaGatekeeper
from supela_union.interaction_principles import GovernanceRegistry
reg = GovernanceRegistry()
reg.register_principal("root", "human", "fp-r")
reg.register_principal("iss", "human", "fp-i", attested_by="root")
reg.register_principal("op", "human", "fp-o", attested_by="root")
gk = SupelaGatekeeper(reg, b"secret-key-at-least-16-bytes")
g = gk.issue_grant(grant_id="g1", principal_id="op", issuer_id="iss", scope="local:z", rights={"read"}, issued_at_utc=100, expires_at_utc=200)
d = gk.evaluate(grant=g, principal_id="op", action_scope="local:z/a", required_rights={"read"}, now_utc=201)
assert not d.allowed
""",
    ),
    Mutant(
        "MUT-12_P04_LOCAL_TO_GLOBAL_ESCALATION",
        "supela_union/gatekeeper.py",
        'if g.startswith("local:") and a.startswith("global:"):\n        return False',
        'if g.startswith("local:") and a.startswith("global:"):\n        return True',
        """
from supela_union.gatekeeper import SupelaGatekeeper
from supela_union.interaction_principles import GovernanceRegistry
reg = GovernanceRegistry()
reg.register_principal("root", "human", "fp-r")
reg.register_principal("iss", "human", "fp-i", attested_by="root")
reg.register_principal("op", "human", "fp-o", attested_by="root")
gk = SupelaGatekeeper(reg, b"secret-key-at-least-16-bytes")
g = gk.issue_grant(grant_id="g1", principal_id="op", issuer_id="iss", scope="local:z", rights={"read"}, issued_at_utc=100, expires_at_utc=500)
d = gk.evaluate(grant=g, principal_id="op", action_scope="global:prod", required_rights={"read"}, now_utc=200)
assert not d.allowed
""",
    ),
)


def main() -> int:
    # Capture du sceau canonique avant toute mutation
    sys.path.insert(0, str(ROOT))
    from supela_union.interaction_principles import INTERACTION_PRINCIPLES_SEAL

    killed = 0
    survived: list[str] = []

    for m in MUTANTS:
        with tempfile.TemporaryDirectory(prefix=f"supela_mut_{m.mutant_id}_") as tmp:
            troot = Path(tmp)
            shutil.copytree(ROOT / "supela_union", troot / "supela_union")
            shutil.copytree(ROOT / "tools", troot / "tools")
            target_file = troot / m.rel_path
            raw_bytes = target_file.read_bytes()
            has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
            text = raw_bytes.decode("utf-8-sig")
            if m.target not in text:
                print(f"[MUTATION] ERROR: target not found for {m.mutant_id}", file=sys.stderr)
                return 1
            mutated = text.replace(m.target, m.replacement, 1)
            # Pour MUT-12, contourne aussi le garde redondant dans evaluate() pour tester le garde _scope_covers
            if m.mutant_id == "MUT-12_P04_LOCAL_TO_GLOBAL_ESCALATION":
                mutated = mutated.replace(
                    'if grant.scope.startswith("local:") and action_scope.startswith("global:"):',
                    "if False:",
                    1,
                )
            out_bytes = mutated.encode("utf-8-sig" if has_bom else "utf-8")
            target_file.write_bytes(out_bytes)

            probe = f'EXPECTED_SEAL = "{INTERACTION_PRINCIPLES_SEAL}"\n' + m.probe_code
            proc = subprocess.run(
                [sys.executable, "-c", probe],
                cwd=str(troot),
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                killed += 1
                print(f"  [KILLED] {m.mutant_id}")
            else:
                survived.append(m.mutant_id)
                print(f"  [SURVIVED] {m.mutant_id}", file=sys.stderr)

    print(f"[MUTATION] Score: {killed}/{len(MUTANTS)} mutants tués")
    if survived:
        print(f"[MUTATION] ECHEC — survivants: {survived}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
