"""Validateur BIP-VAL-UNICODE-01 v1.1.0 (candidat isolé, hors canon Supela).

Implémente strictement UAX #15 (NFC uniquement sur copie de comparaison),
les contrôles V1..V5, la séparation entre équivalence Unicode et validation
sémantique, et l'interdiction de NFKC/NFKD sur contenu probatoire.

Aucune dépendance externe (stdlib uniquement, 0 USD PMU).
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass
from enum import Enum


RULE_ID = "BIP-VAL-UNICODE-01"
RULE_VERSION = "1.1.0"


class Verdict(str, Enum):
    PASS_IDENTITE = "PASS_IDENTITÉ"
    PASS_NFC = "PASS_NFC"
    DIVERGENT = "DIVERGENT"
    INCONNU = "INCONNU"


@dataclass(frozen=True)
class UnicodeArtifact:
    """Artefact probatoire immuable conservant texte et octets originaux (V1)."""

    text: str
    raw_bytes: bytes
    encoding: str = "utf-8"

    @classmethod
    def from_text(cls, text: str, *, encoding: str = "utf-8") -> UnicodeArtifact:
        if not isinstance(text, str):
            raise TypeError("text must be a str")
        return cls(text=text, raw_bytes=text.encode(encoding), encoding=encoding)

    @classmethod
    def from_bytes(cls, raw_bytes: bytes, *, encoding: str = "utf-8") -> UnicodeArtifact:
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise TypeError("raw_bytes must be bytes")
        raw = bytes(raw_bytes)
        return cls(text=raw.decode(encoding, errors="strict"), raw_bytes=raw, encoding=encoding)

    @property
    def sha256_raw(self) -> str:
        return hashlib.sha256(self.raw_bytes).hexdigest()


@dataclass(frozen=True)
class ProvenanceRecord:
    """Métadonnées de provenance exigées par V5."""

    authority: str
    context: str
    transformation: str = "NFC_COPY_ONLY"
    unicode_version: str = unicodedata.unidata_version


@dataclass(frozen=True)
class SemanticAttestation:
    """Attestation sémantique séparée exigée par V4 (jamais inférée de NFC)."""

    validated: bool
    reference: str = ""
    authority: str = ""


@dataclass(frozen=True)
class UnicodeValidationReport:
    """Rapport complet et auditable d'une comparaison BIP-VAL-UNICODE-01."""

    rule_id: str
    rule_version: str
    verdict: Verdict
    v1_original_preserved: bool
    v2_nfc_copy_only: bool
    v3_identity_distinguished: bool
    v4_semantic_validated: bool
    v5_provenance_verified: bool
    exact_identity: bool
    nfc_equivalent: bool
    can_advance_channel: bool
    original_a_sha256: str | None
    original_b_sha256: str | None
    provenance: ProvenanceRecord | None
    observations: tuple[str, ...]
    not_demonstrated: tuple[str, ...]


def validate_unicode_pair(
    a: UnicodeArtifact | None,
    b: UnicodeArtifact | None,
    *,
    provenance: ProvenanceRecord | None,
    semantic: SemanticAttestation | None = None,
    normalization_form: str = "NFC",
) -> UnicodeValidationReport:
    """Compare deux artefacts Unicode selon BIP-VAL-UNICODE-01 v1.1.0.

    - Fail-closed vers INCONNU si une entrée ou la provenance V5 manque.
    - Rejette toute forme NFKC/NFKD (DIVERGENT / interdiction probatoire).
    - Ne promeut jamais PASS_NFC ou PASS_IDENTITÉ en validation sémantique V4.
    """
    observations: list[str] = []
    not_demonstrated: list[str] = []

    if normalization_form != "NFC":
        observations.append(
            f"Forme de normalisation interdite pour contenu probatoire : {normalization_form!r} (seule 'NFC' sur copie est autorisée)"
        )
        not_demonstrated.append("Équivalence canonique NFC non évaluée")
        not_demonstrated.append("Équivalence sémantique non démontrée")
        return UnicodeValidationReport(
            rule_id=RULE_ID,
            rule_version=RULE_VERSION,
            verdict=Verdict.DIVERGENT,
            v1_original_preserved=True,
            v2_nfc_copy_only=False,
            v3_identity_distinguished=False,
            v4_semantic_validated=False,
            v5_provenance_verified=False,
            exact_identity=False,
            nfc_equivalent=False,
            can_advance_channel=False,
            original_a_sha256=a.sha256_raw if a is not None else None,
            original_b_sha256=b.sha256_raw if b is not None else None,
            provenance=provenance,
            observations=tuple(observations),
            not_demonstrated=tuple(not_demonstrated),
        )

    if a is None or b is None:
        observations.append("Artefact manquant : comparaison impossible")
        not_demonstrated.append("Identité exacte, équivalence NFC et sens non établis")
        return UnicodeValidationReport(
            rule_id=RULE_ID,
            rule_version=RULE_VERSION,
            verdict=Verdict.INCONNU,
            v1_original_preserved=False,
            v2_nfc_copy_only=False,
            v3_identity_distinguished=False,
            v4_semantic_validated=False,
            v5_provenance_verified=False,
            exact_identity=False,
            nfc_equivalent=False,
            can_advance_channel=False,
            original_a_sha256=a.sha256_raw if a is not None else None,
            original_b_sha256=b.sha256_raw if b is not None else None,
            provenance=provenance,
            observations=tuple(observations),
            not_demonstrated=tuple(not_demonstrated),
        )

    # V5 : vérification stricte de provenance
    v5_ok = (
        provenance is not None
        and bool(provenance.authority.strip())
        and bool(provenance.context.strip())
        and bool(provenance.transformation.strip())
        and bool(provenance.unicode_version.strip())
    )
    if not v5_ok:
        observations.append("V5 non satisfait : provenance incomplète (autorité, contexte ou version Unicode manquante)")
        not_demonstrated.append("Provenance vérifiée absente (verdict INCONNU)")
        not_demonstrated.append("Équivalence sémantique non démontrée")
        return UnicodeValidationReport(
            rule_id=RULE_ID,
            rule_version=RULE_VERSION,
            verdict=Verdict.INCONNU,
            v1_original_preserved=True,
            v2_nfc_copy_only=False,
            v3_identity_distinguished=False,
            v4_semantic_validated=False,
            v5_provenance_verified=False,
            exact_identity=False,
            nfc_equivalent=False,
            can_advance_channel=False,
            original_a_sha256=a.sha256_raw,
            original_b_sha256=b.sha256_raw,
            provenance=provenance,
            observations=tuple(observations),
            not_demonstrated=tuple(not_demonstrated),
        )

    # V1 : vérification d'intégrité des originaux (copie jamais substituée)
    sha_a_before = a.sha256_raw
    sha_b_before = b.sha256_raw

    # V2 : normalisation NFC sur copie locale uniquement
    nfc_a = unicodedata.normalize("NFC", str(a.text))
    nfc_b = unicodedata.normalize("NFC", str(b.text))

    v1_ok = (
        a.sha256_raw == sha_a_before
        and b.sha256_raw == sha_b_before
        and a.raw_bytes == a.text.encode(a.encoding)
        and b.raw_bytes == b.text.encode(b.encoding)
    )
    v2_ok = True

    # V3 : distinction explicite identité exacte vs équivalence canonique NFC
    exact_identity = a.raw_bytes == b.raw_bytes and a.text == b.text
    nfc_equivalent = nfc_a == nfc_b
    v3_ok = True

    # V4 : validation sémantique séparée et explicite
    v4_ok = (
        semantic is not None
        and semantic.validated is True
        and bool(semantic.reference.strip())
        and bool(semantic.authority.strip())
    )

    if exact_identity:
        verdict = Verdict.PASS_IDENTITE
        observations.append("V1/V3 : octets et codepoints originaux strictement identiques")
    elif nfc_equivalent:
        verdict = Verdict.PASS_NFC
        observations.append("V2/V3 : équivalence canonique NFC établie sur copie ; originaux binaires distincts")
    else:
        verdict = Verdict.DIVERGENT
        observations.append("V3 : divergence détectée (ni identité exacte ni équivalence canonique NFC)")

    if v4_ok:
        observations.append(
            f"V4 : attestation sémantique séparée fournie (référence={semantic.reference}, autorité={semantic.authority})"
        )
    else:
        not_demonstrated.append(
            "V4 : validation sémantique séparée non établie (aucune équivalence Unicode ne vaut validation du sens)"
        )

    can_advance_channel = verdict in (Verdict.PASS_IDENTITE, Verdict.PASS_NFC) and v1_ok and v2_ok and v3_ok and v4_ok and v5_ok

    return UnicodeValidationReport(
        rule_id=RULE_ID,
        rule_version=RULE_VERSION,
        verdict=verdict,
        v1_original_preserved=v1_ok,
        v2_nfc_copy_only=v2_ok,
        v3_identity_distinguished=v3_ok,
        v4_semantic_validated=v4_ok,
        v5_provenance_verified=v5_ok,
        exact_identity=exact_identity,
        nfc_equivalent=nfc_equivalent,
        can_advance_channel=can_advance_channel,
        original_a_sha256=a.sha256_raw,
        original_b_sha256=b.sha256_raw,
        provenance=provenance,
        observations=tuple(observations),
        not_demonstrated=tuple(not_demonstrated),
    )
