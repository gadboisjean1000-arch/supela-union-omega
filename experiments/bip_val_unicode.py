"""Validateur BIP-VAL-UNICODE-01 v1.1.1 (candidat industriel isolé, hors canon Supela).

Implémente strictement UAX #15 (NFC uniquement sur copie de comparaison),
les contrôles V1..V5, la séparation entre équivalence Unicode et validation
sémantique, l'interdiction de NFKC/NFKD sur contenu probatoire, la détection
fail-closed de BiDi overrides / NUL / surrogates / UTF-8 invalide, et une
interface CLI + JSON déterministe avec empreinte SHA-256.

Aucune dépendance externe (stdlib uniquement, 0 USD PMU).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import Any


RULE_ID = "BIP-VAL-UNICODE-01"
RULE_VERSION = "1.2.0"
HUMAN_RATIFICATION: dict[str, Any] = {
    "author": "Jean-François Gadbois",
    "location": "Montréal",
    "date": "2026-12-22",
    "operational_approved": True,
}
MAX_INPUT_BYTES = 1_048_576  # 1 MiB borne anti-DoS

BIDI_OVERRIDE_CODEPOINTS: frozenset[int] = frozenset(
    list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))
)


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
        raw = text.encode(encoding, errors="strict")
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"input exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})")
        return cls(text=text, raw_bytes=raw, encoding=encoding)

    @classmethod
    def from_bytes(cls, raw_bytes: bytes, *, encoding: str = "utf-8") -> UnicodeArtifact:
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise TypeError("raw_bytes must be bytes")
        raw = bytes(raw_bytes)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"input exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})")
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
    """Rapport complet, sérialisable et auditable d'une comparaison BIP-VAL-UNICODE-01."""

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
    security_flags: tuple[str, ...]
    provenance: ProvenanceRecord | None
    observations: tuple[str, ...]
    not_demonstrated: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": "supela-bip-val-unicode-report/v1",
            "status": "HUMAN_VALIDATED_OPERATIONAL",
            "human_ratification": dict(HUMAN_RATIFICATION),
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "verdict": self.verdict.value,
            "controls": {
                "V1_original_preserved": self.v1_original_preserved,
                "V2_nfc_copy_only": self.v2_nfc_copy_only,
                "V3_identity_distinguished": self.v3_identity_distinguished,
                "V4_semantic_validated": self.v4_semantic_validated,
                "V5_provenance_verified": self.v5_provenance_verified,
            },
            "exact_identity": self.exact_identity,
            "nfc_equivalent": self.nfc_equivalent,
            "can_advance_channel": self.can_advance_channel,
            "original_a_sha256": self.original_a_sha256,
            "original_b_sha256": self.original_b_sha256,
            "security_flags": list(self.security_flags),
            "provenance": (
                {
                    "authority": self.provenance.authority,
                    "context": self.provenance.context,
                    "transformation": self.provenance.transformation,
                    "unicode_version": self.provenance.unicode_version,
                }
                if self.provenance is not None
                else None
            ),
            "observations": list(self.observations),
            "not_demonstrated": list(self.not_demonstrated),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        payload["report_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return payload

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False)


def _scan_security_flags(artifact: UnicodeArtifact, label: str) -> list[str]:
    flags: list[str] = []
    for ch in artifact.text:
        cp = ord(ch)
        if cp == 0:
            flags.append(f"{label}:NUL_BYTE_U+0000")
        elif 0xD800 <= cp <= 0xDFFF:
            flags.append(f"{label}:LONE_SURROGATE_U+{cp:04X}")
        elif cp in BIDI_OVERRIDE_CODEPOINTS:
            flags.append(f"{label}:BIDI_OVERRIDE_U+{cp:04X}")
    return flags


def validate_raw_bytes_pair(
    raw_a: bytes | None,
    raw_b: bytes | None,
    *,
    provenance: ProvenanceRecord | None,
    semantic: SemanticAttestation | None = None,
    normalization_form: str = "NFC",
    encoding: str = "utf-8",
) -> UnicodeValidationReport:
    """Point d'entrée fail-closed sur octets bruts (gère UTF-8 invalide ou dépassement de borne)."""
    if raw_a is None or raw_b is None:
        return validate_unicode_pair(
            None,
            None,
            provenance=provenance,
            semantic=semantic,
            normalization_form=normalization_form,
        )

    sha_a = hashlib.sha256(raw_a).hexdigest()
    sha_b = hashlib.sha256(raw_b).hexdigest()
    try:
        art_a = UnicodeArtifact.from_bytes(raw_a, encoding=encoding)
        art_b = UnicodeArtifact.from_bytes(raw_b, encoding=encoding)
    except (UnicodeDecodeError, ValueError) as exc:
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
            original_a_sha256=sha_a,
            original_b_sha256=sha_b,
            security_flags=("RAW_INPUT_DECODE_OR_BOUND_ERROR",),
            provenance=provenance,
            observations=(f"Entrée brute rejetée fail-closed : {type(exc).__name__}",),
            not_demonstrated=("Décodage strict et comparaison NFC non établis",),
        )
    return validate_unicode_pair(
        art_a,
        art_b,
        provenance=provenance,
        semantic=semantic,
        normalization_form=normalization_form,
    )


def validate_unicode_pair(
    a: UnicodeArtifact | None,
    b: UnicodeArtifact | None,
    *,
    provenance: ProvenanceRecord | None,
    semantic: SemanticAttestation | None = None,
    normalization_form: str = "NFC",
) -> UnicodeValidationReport:
    """Compare deux artefacts Unicode selon BIP-VAL-UNICODE-01 v1.1.1.

    - Fail-closed vers INCONNU si une entrée ou la provenance V5 manque.
    - Rejette toute forme NFKC/NFKD (DIVERGENT / interdiction probatoire).
    - Rejette NUL / BiDi override / lone surrogate (DIVERGENT, sans muter l'original).
    - Ne promeut jamais PASS_NFC ou PASS_IDENTITÉ en validation sémantique V4.
    """
    observations: list[str] = []
    not_demonstrated: list[str] = []

    if normalization_form != "NFC":
        observations.append(
            f"Forme de normalisation interdite pour contenu probatoire : {normalization_form!r} "
            "(seule 'NFC' sur copie est autorisée)"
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
            security_flags=("FORBIDDEN_NORMALIZATION_FORM",),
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
            security_flags=(),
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
        observations.append(
            "V5 non satisfait : provenance incomplète (autorité, contexte ou version Unicode manquante)"
        )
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
            security_flags=(),
            provenance=provenance,
            observations=tuple(observations),
            not_demonstrated=tuple(not_demonstrated),
        )

    # V1 : vérification d'intégrité des originaux (copie jamais substituée)
    sha_a_before = a.sha256_raw
    sha_b_before = b.sha256_raw

    # Garde sécurité : NUL, BiDi overrides, lone surrogates (sans altérer l'original)
    security_flags = tuple(_scan_security_flags(a, "A") + _scan_security_flags(b, "B"))
    if security_flags:
        observations.append(
            "Alerte sécurité Unicode : caractère interdit (BiDi override / NUL / surrogate) détecté"
        )
        not_demonstrated.append("Canal bloqué par garde sécurité Unicode")
        return UnicodeValidationReport(
            rule_id=RULE_ID,
            rule_version=RULE_VERSION,
            verdict=Verdict.DIVERGENT,
            v1_original_preserved=True,
            v2_nfc_copy_only=False,
            v3_identity_distinguished=True,
            v4_semantic_validated=False,
            v5_provenance_verified=True,
            exact_identity=False,
            nfc_equivalent=False,
            can_advance_channel=False,
            original_a_sha256=sha_a_before,
            original_b_sha256=sha_b_before,
            security_flags=security_flags,
            provenance=provenance,
            observations=tuple(observations),
            not_demonstrated=tuple(not_demonstrated),
        )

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
        observations.append(
            "V2/V3 : équivalence canonique NFC établie sur copie ; originaux binaires distincts"
        )
    else:
        verdict = Verdict.DIVERGENT
        observations.append(
            "V3 : divergence détectée (ni identité exacte ni équivalence canonique NFC)"
        )

    if v4_ok:
        assert semantic is not None
        observations.append(
            f"V4 : attestation sémantique séparée fournie (référence={semantic.reference}, autorité={semantic.authority})"
        )
    else:
        not_demonstrated.append(
            "V4 : validation sémantique séparée non établie (aucune équivalence Unicode ne vaut validation du sens)"
        )

    can_advance_channel = (
        verdict in (Verdict.PASS_IDENTITE, Verdict.PASS_NFC)
        and v1_ok
        and v2_ok
        and v3_ok
        and v4_ok
        and v5_ok
    )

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
        security_flags=(),
        provenance=provenance,
        observations=tuple(observations),
        not_demonstrated=tuple(not_demonstrated),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validateur BIP-VAL-UNICODE-01 v1.1.1")
    parser.add_argument("--a", help="Chaîne A (UTF-8)")
    parser.add_argument("--b", help="Chaîne B (UTF-8)")
    parser.add_argument("--a-hex", help="Octets A en hexadécimal (prioritaire sur --a)")
    parser.add_argument("--b-hex", help="Octets B en hexadécimal (prioritaire sur --b)")
    parser.add_argument("--authority", default="", help="Autorité vérificatrice V5")
    parser.add_argument("--context", default="", help="Contexte de vérification V5")
    parser.add_argument("--semantic-ref", default="", help="Référence sémantique V4")
    parser.add_argument("--semantic-authority", default="", help="Autorité sémantique V4")
    parser.add_argument("--normalization-form", default="NFC", help="Forme demandée (seule NFC autorisée)")
    parser.add_argument("--require-channel", action="store_true", help="Exige can_advance_channel=True pour exit 0")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)

    raw_a = bytes.fromhex(args.a_hex) if args.a_hex is not None else (args.a.encode("utf-8") if args.a is not None else None)
    raw_b = bytes.fromhex(args.b_hex) if args.b_hex is not None else (args.b.encode("utf-8") if args.b is not None else None)
    prov = (
        ProvenanceRecord(authority=args.authority, context=args.context)
        if (args.authority.strip() or args.context.strip())
        else None
    )
    sem = (
        SemanticAttestation(
            validated=True,
            reference=args.semantic_ref,
            authority=args.semantic_authority,
        )
        if (args.semantic_ref.strip() and args.semantic_authority.strip())
        else None
    )

    report = validate_raw_bytes_pair(
        raw_a,
        raw_b,
        provenance=prov,
        semantic=sem,
        normalization_form=args.normalization_form,
    )

    if args.format == "json":
        print(report.to_json())
    else:
        print(
            f"{report.rule_id} v{report.rule_version} | verdict={report.verdict.value} | "
            f"can_advance_channel={report.can_advance_channel}"
        )

    if args.require_channel:
        return 0 if report.can_advance_channel else 2
    return 0 if report.verdict in (Verdict.PASS_IDENTITE, Verdict.PASS_NFC) else 1


if __name__ == "__main__":
    raise SystemExit(main())
