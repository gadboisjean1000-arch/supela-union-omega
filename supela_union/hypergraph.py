"""B-hypergraphe épistémique unifié (CE-001/002, CTO-05, CTO-16 EaaS, Tarjan SCC, Règle A12)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .canonical import canonical_sha256
from .interaction_principles import GovernanceRegistry
from .lattice import EpistemicStatus


class FundamentalRightInviolableError(PermissionError):
    """Levée lors d'une tentative de reset ou révocation sur un droit fondamental (IP-15)."""


class RelationType(StrEnum):
    """4 relations formelles EaaS (CTO-16)."""

    DEPENDENCY = "DEPENDENCY"
    JUSTIFICATION = "JUSTIFICATION"
    ALTERNATIVE_PATH = "ALTERNATIVE_PATH"
    INVALIDATION = "INVALIDATION"


@dataclass
class History4DEntry:
    """Entrée chaînée SHA-256 de l'historique 4D (jamais effacée)."""

    seq: int
    event: str
    node_id: str
    detail: str
    prev_hash: str
    entry_hash: str


@dataclass
class HypergraphNode:
    """Nœud du B-hypergraphe épistémique unifié."""

    node_id: str
    jurisdiction: str = "LOCAL_SUPELA"
    is_fundamental_right: bool = False
    epistemic_status: EpistemicStatus = EpistemicStatus.POSITED
    usable_as_proof: bool = False
    structurally_available: bool = True
    eaas_state: str = "INCONNU"
    origin_ids: tuple[str, ...] = ()
    provenance_lineage: tuple[str, ...] = ()
    external_anchor_verified: bool = False
    external_anchor_verifier: str | None = None
    external_anchor_source_origins: tuple[str, ...] = ()
    history: list[History4DEntry] = field(default_factory=list)


@dataclass(frozen=True)
class BHyperedge:
    """Hyperarête orientée reliant un ensemble de prémisses (tail) à une cible (head)."""

    edge_id: str
    relation: RelationType
    tail_ids: tuple[str, ...]
    head_id: str
    clause_id: str = "default"
    weight: float = 1.0
    threshold: float = 1.0
    require_all: bool = True


class UnifiedEpistemicHypergraph:
    """Unifie B-hypergraphe de justifications, EaaS (CTO-16) et émergence relationnelle (CTO-05)."""

    def __init__(self, registry: GovernanceRegistry | None = None) -> None:
        self.registry = registry
        self.nodes: dict[str, HypergraphNode] = {}
        self.edges: dict[str, BHyperedge] = {}
        self.history_chain: list[History4DEntry] = []
        self._last_hash: str = "0" * 64

    def _record_history(self, event: str, node_id: str, detail: str) -> None:
        seq = len(self.history_chain)
        payload = {
            "seq": seq,
            "event": event,
            "node_id": node_id,
            "detail": detail,
            "prev_hash": self._last_hash,
        }
        entry_hash = canonical_sha256(payload)
        entry = History4DEntry(
            seq=seq,
            event=event,
            node_id=node_id,
            detail=detail,
            prev_hash=self._last_hash,
            entry_hash=entry_hash,
        )
        self.history_chain.append(entry)
        self._last_hash = entry_hash
        if node_id in self.nodes:
            self.nodes[node_id].history.append(entry)

    def verify_history_chain(self) -> bool:
        """Vérifie l'intégrité intégrale de la chaîne d'historique 4D."""
        prev = "0" * 64
        for expected_seq, entry in enumerate(self.history_chain):
            if entry.seq != expected_seq or entry.prev_hash != prev:
                return False
            recomputed = canonical_sha256(
                {
                    "seq": entry.seq,
                    "event": entry.event,
                    "node_id": entry.node_id,
                    "detail": entry.detail,
                    "prev_hash": entry.prev_hash,
                }
            )
            if recomputed != entry.entry_hash:
                return False
            prev = entry.entry_hash
        return prev == self._last_hash

    def add_node(
        self,
        node_id: str,
        *,
        jurisdiction: str = "LOCAL_SUPELA",
        is_fundamental_right: bool = False,
        epistemic_status: EpistemicStatus = EpistemicStatus.POSITED,
        usable_as_proof: bool = False,
        origin_ids: Sequence[str] = (),
        provenance_lineage: Sequence[str] = (),
    ) -> HypergraphNode:
        # Interdiction d'enregistrer directement en ESTABLISHED (CTO-04)
        if epistemic_status == EpistemicStatus.ESTABLISHED and usable_as_proof:
            raise ValueError("DIRECT_ESTABLISHED_FORBIDDEN_WITHOUT_EXTERNAL_ANCHOR")
        node = HypergraphNode(
            node_id=node_id,
            jurisdiction=jurisdiction,
            is_fundamental_right=is_fundamental_right,
            epistemic_status=epistemic_status,
            usable_as_proof=usable_as_proof,
            structurally_available=True,
            eaas_state="ETABLI" if usable_as_proof else "INCONNU",
            origin_ids=tuple(sorted(set(origin_ids))),
            provenance_lineage=tuple(sorted(set(provenance_lineage) | set(origin_ids))),
        )
        self.nodes[node_id] = node
        self._record_history("ADD_NODE", node_id, f"jurisdiction={jurisdiction}")
        return node

    def add_edge(self, edge: BHyperedge) -> None:
        for nid in (*edge.tail_ids, edge.head_id):
            if nid not in self.nodes:
                raise KeyError(f"DANGLING_HYPEREDGE_NODE: {nid}")
        if not edge.tail_ids:
            raise ValueError("EMPTY_HYPEREDGE_TAIL")
        if edge.weight <= 0 or edge.threshold <= 0:
            raise ValueError("NON_POSITIVE_WEIGHT_OR_THRESHOLD")
        self.edges[edge.edge_id] = edge
        self._record_history(
            "ADD_EDGE",
            edge.head_id,
            f"{edge.edge_id}:{edge.relation.value}:{','.join(edge.tail_ids)}->{edge.head_id}",
        )

    def _adjacency(self, relations: frozenset[RelationType]) -> dict[str, list[str]]:
        adj: dict[str, list[str]] = {nid: [] for nid in self.nodes}
        for edge in self.edges.values():
            if edge.relation not in relations:
                continue
            for tail in edge.tail_ids:
                adj[tail].append(edge.head_id)
        return adj

    def detect_sccs(
        self,
        relations: frozenset[RelationType] = frozenset(
            {RelationType.JUSTIFICATION, RelationType.ALTERNATIVE_PATH, RelationType.DEPENDENCY}
        ),
    ) -> list[tuple[str, ...]]:
        """Algorithme exact de Tarjan retournant toutes les composantes fortement connexes."""
        adj = self._adjacency(relations)
        index_counter = 0
        stack: list[str] = []
        on_stack: set[str] = set()
        indices: dict[str, int] = {}
        lowlinks: dict[str, int] = {}
        sccs: list[tuple[str, ...]] = []

        def strongconnect(v: str) -> None:
            nonlocal index_counter
            indices[v] = index_counter
            lowlinks[v] = index_counter
            index_counter += 1
            stack.append(v)
            on_stack.add(v)

            for w in sorted(adj.get(v, ())):
                if w not in indices:
                    strongconnect(w)
                    lowlinks[v] = min(lowlinks[v], lowlinks[w])
                elif w in on_stack:
                    lowlinks[v] = min(lowlinks[v], indices[w])

            if lowlinks[v] == indices[v]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                sccs.append(tuple(sorted(comp)))

        for node_id in sorted(self.nodes):
            if node_id not in indices:
                strongconnect(node_id)
        return sorted(sccs)

    def _cyclic_sccs(self) -> list[tuple[str, ...]]:
        sccs = self.detect_sccs()
        cyclic: list[tuple[str, ...]] = []
        for comp in sccs:
            if len(comp) > 1:
                cyclic.append(comp)
            elif len(comp) == 1:
                nid = comp[0]
                if any(
                    nid in e.tail_ids and e.head_id == nid
                    for e in self.edges.values()
                    if e.relation
                    in {
                        RelationType.JUSTIFICATION,
                        RelationType.ALTERNATIVE_PATH,
                        RelationType.DEPENDENCY,
                    }
                ):
                    cyclic.append(comp)
        return cyclic

    def verify_external_anchor(
        self,
        node_id: str,
        *,
        verifier_id: str,
        source_active: bool,
        proof_valid_unexpired: bool,
        pi0_active: bool,
        anchor_origin_ids: Sequence[str],
    ) -> dict[str, Any]:
        """Vérifie un ancrage externe indépendant (CTO-16) — refuse l'auto-validation de cycle."""
        node = self.nodes[node_id]
        if self.registry is not None:
            self.registry.assert_human_governance_role(verifier_id, "PROOF_VERIFIER")
        if pi0_active:
            raise ValueError("ANCHOR_BLOCKED_BY_PI0")
        if not source_active or not proof_valid_unexpired:
            raise ValueError("ANCHOR_SOURCE_OR_PROOF_INVALID")
        if verifier_id in node.origin_ids:
            raise ValueError("ANCHOR_VERIFIER_NOT_INDEPENDENT_OF_ORIGIN")

        anchor_origins = set(anchor_origin_ids)
        for comp in self._cyclic_sccs():
            if node_id in comp:
                # L'ancrage ne peut dépendre d'aucun nœud membre du cycle
                cycle_members = set(comp)
                if anchor_origins & cycle_members:
                    raise ValueError("ANCHOR_NOT_INDEPENDENT_OF_CYCLE")

        node.external_anchor_verified = True
        node.external_anchor_verifier = verifier_id
        node.external_anchor_source_origins = tuple(sorted(anchor_origins))
        node.epistemic_status = EpistemicStatus.ESTABLISHED
        node.usable_as_proof = True
        node.eaas_state = "ETABLI"
        self._record_history("VERIFY_EXTERNAL_ANCHOR", node_id, f"verifier={verifier_id}")
        return {
            "node_id": node_id,
            "external_anchor_verified": True,
            "verifier_id": verifier_id,
            "epistemic_status": node.epistemic_status.value,
        }

    def evaluate_eaas_cycles_and_invalidations(self) -> dict[str, Any]:
        """Applique la règle anti-cycle Tarjan SCC et les contre-preuves INVALIDATION."""
        unanchored_nodes: set[str] = set()
        for comp in self._cyclic_sccs():
            has_valid_anchor = any(self.nodes[n].external_anchor_verified for n in comp)
            if not has_valid_anchor:
                for n in comp:
                    node = self.nodes[n]
                    node.usable_as_proof = False
                    node.eaas_state = "INCONNU"
                    if node.epistemic_status == EpistemicStatus.ESTABLISHED:
                        node.epistemic_status = EpistemicStatus.HYPOTHETICAL
                    unanchored_nodes.add(n)
                    self._record_history("CYCLE_UNANCHORED", n, f"scc={','.join(comp)}")

        invalidated_nodes: set[str] = set()
        for edge in self.edges.values():
            if edge.relation != RelationType.INVALIDATION:
                continue
            if all(
                self.nodes[t].usable_as_proof and self.nodes[t].eaas_state == "ETABLI"
                for t in edge.tail_ids
            ):
                target = self.nodes[edge.head_id]
                target.usable_as_proof = False
                target.eaas_state = "CONTRADICTOIRE"
                if target.epistemic_status == EpistemicStatus.ESTABLISHED:
                    target.epistemic_status = EpistemicStatus.HYPOTHETICAL
                invalidated_nodes.add(target.node_id)
                self._record_history("INVALIDATED", target.node_id, f"edge={edge.edge_id}")

        return {
            "cyclic_sccs": [list(c) for c in self._cyclic_sccs()],
            "unanchored_nodes": sorted(unanchored_nodes),
            "invalidated_nodes": sorted(invalidated_nodes),
            "history_chain_valid": self.verify_history_chain(),
        }

    def epistemic_reset(self, node_id: str, *, reason: str = "retrait du droit de preuve") -> None:
        """Reset épistémique (CTO-16) : retire usable_as_proof sans effacer ni casser la structure."""
        node = self.nodes[node_id]
        if node.is_fundamental_right:
            raise FundamentalRightInviolableError(f"FUNDAMENTAL_RIGHT_INVIOLABLE: {node_id}")
        node.usable_as_proof = False
        node.external_anchor_verified = False
        node.eaas_state = "INCONNU"
        node.epistemic_status = EpistemicStatus.HYPOTHETICAL
        self._record_history("EPISTEMIC_RESET", node_id, reason)

    def structural_reset(
        self, node_id: str, *, reason: str = "indisponibilite structurelle"
    ) -> list[str]:
        """Reset structurel (CTO-16) : propage l'indisponibilité DEPENDENCY sans effacer l'historique."""
        root = self.nodes[node_id]
        if root.is_fundamental_right:
            raise FundamentalRightInviolableError(f"FUNDAMENTAL_RIGHT_INVIOLABLE: {node_id}")

        affected: list[str] = []
        queue = [node_id]
        seen: set[str] = set()
        dep_adj = self._adjacency(frozenset({RelationType.DEPENDENCY}))

        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            n = self.nodes[cur]
            if n.is_fundamental_right:
                raise FundamentalRightInviolableError(f"FUNDAMENTAL_RIGHT_INVIOLABLE: {cur}")
            n.structurally_available = False
            n.usable_as_proof = False
            n.eaas_state = "STRUCTURELLEMENT_INDISPONIBLE"
            affected.append(cur)
            self._record_history("STRUCTURAL_RESET", cur, reason)
            for dep in sorted(dep_adj.get(cur, ())):
                if dep not in seen:
                    queue.append(dep)
        return affected

    def check_path_independence(self, node_a: str, node_b: str) -> dict[str, Any]:
        """Compare les lignées déclarées pour détecter les fausses indépendances."""
        lin_a = set(self.nodes[node_a].provenance_lineage)
        lin_b = set(self.nodes[node_b].provenance_lineage)
        shared = sorted(lin_a & lin_b)
        return {
            "node_a": node_a,
            "node_b": node_b,
            "shared_lineage": shared,
            "declared_independent": len(shared) == 0,
            "undeclared_common_cause_caveat": "Les causes communes non déclarées ne sont pas éliminées.",
        }

    def evaluate_relational_emergence(
        self,
        entity_a: str,
        entity_b: str,
        relation_id: str,
        obs_a: Iterable[str],
        obs_b: Iterable[str],
        obs_ab: Iterable[str],
        *,
        conditions_a: Mapping[str, Any],
        conditions_b: Mapping[str, Any],
        conditions_r: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Critère CTO-05 : P(A,B,R|C) \\ (P(A|C) ∪ P(B|C)) != ∅ sous empreinte C identique.

        Rejette E > A + B, garantit l'absence de diminution des parties et plafonne au statut EMERGENT.
        """
        if entity_a == entity_b:
            raise ValueError("SYBIL_RELATIONAL_MEMBERS_IDENTICAL")
        ha = canonical_sha256(dict(conditions_a))
        hb = canonical_sha256(dict(conditions_b))
        hr = canonical_sha256(dict(conditions_r))
        if not (ha == hb == hr):
            raise ValueError(
                f"CONDITIONS_MISMATCH: C_A={ha[:12]} C_B={hb[:12]} C_R={hr[:12]}"
            )

        set_a = set(obs_a)
        set_b = set(obs_b)
        set_ab = set(obs_ab)
        witnesses = sorted(set_ab - (set_a | set_b))
        status = "WITNESSED" if witnesses else "NOT_ESTABLISHED"

        if witnesses and relation_id not in self.nodes:
            self.add_node(
                relation_id,
                epistemic_status=EpistemicStatus.EMERGENT,
                usable_as_proof=False,
                origin_ids=(entity_a, entity_b),
                provenance_lineage=(entity_a, entity_b),
            )
            self._record_history(
                "RELATIONAL_EMERGENCE",
                relation_id,
                f"witnesses={','.join(witnesses)}",
            )

        return {
            "entity_a": entity_a,
            "entity_b": entity_b,
            "relation_id": relation_id,
            "conditions_sha256": hr,
            "status": status,
            "witnesses": witnesses,
            "diminishes_a": False,
            "diminishes_b": False,
            "cardinal_overclaim_rejected": "E > A + B",
            "max_promoted_status": EpistemicStatus.EMERGENT.value,
            "establishes_truth": False,
        }


def verify_a12_bijection(
    expected_paths: Iterable[str], indexed_paths: Iterable[str]
) -> dict[str, Any]:
    """Vérifie la bijection exacte Règle A12 (0 orphelin, 0 manquant)."""
    exp = {p.replace("\\", "/").strip() for p in expected_paths if p.strip()}
    idx = {p.replace("\\", "/").strip() for p in indexed_paths if p.strip()}
    orphans = sorted(exp - idx)
    missing = sorted(idx - exp)
    return {
        "conforme": not orphans and not missing,
        "expected_count": len(exp),
        "indexed_count": len(idx),
        "orphans": orphans,
        "missing": missing,
    }
