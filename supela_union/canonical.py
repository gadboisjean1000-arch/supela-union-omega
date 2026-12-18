"""Sérialisation JSON canonique déterministe et garde Unicode (opérateur q)."""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from typing import Any

# Caractères de contrôle invisibles et BiDi overrides surveillés (CTO-17 / operateur_q)
BIDI_OVERRIDE_CODEPOINTS: frozenset[int] = frozenset(
    list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))
)
ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    list(range(0x200B, 0x2010)) + [0xFEFF, 0x00AD, 0x2060]
)
MAX_MU_THRESHOLD: float = 0.125


def _reject_non_finite(obj: Any) -> Any:
    """Rejette récursivement NaN / Infinity et les types non canoniques."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, (str, int)):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float forbidden in canonical JSON: {obj!r}")
        # Normalise -0.0 en 0.0 pour l'unicité d'empreinte
        return 0.0 if obj == 0.0 else obj
    if isinstance(obj, (list, tuple)):
        return [_reject_non_finite(item) for item in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON keys must be str, got {type(k).__name__}")
            out[k] = _reject_non_finite(v)
        return out
    raise TypeError(f"Unsupported type in canonical JSON: {type(obj).__name__}")


def canonical_json(obj: Any) -> str:
    """Sérialise un objet en JSON canonique (clés triées, compact, sans NaN/Inf)."""
    clean = _reject_non_finite(obj)
    return json.dumps(
        clean,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_sha256(obj: Any) -> str:
    """Calcule l'empreinte SHA-256 hexadécimale de la forme JSON canonique d'un objet."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Calcule SHA-256 hexadécimal sur des octets bruts."""
    return hashlib.sha256(data).hexdigest()


def _detect_mixed_script_confusable(text: str) -> bool:
    """Détecte les mélanges suspects latin/cyrillique/grec dans un même mot."""
    for token in text.split():
        scripts: set[str] = set()
        for ch in token:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif "LATIN" in name:
                scripts.add("LATIN")
        if len(scripts) > 1:
            return True
    return False


def sanitize_and_guard_text(text: str, *, max_mu: float = MAX_MU_THRESHOLD) -> dict[str, Any]:
    """Applique la normalisation NFKC et le garde anti-injection Unicode (opérateur q).

    Rejette si :
      - caractère BiDi override détecté ;
      - mélange de scripts homoglyphes (latin + cyrillique/grec) dans un même mot ;
      - ratio de distorsion mu = anomalies / max(len(text), 1) > max_mu (défaut 0.125).
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")

    bidi_hits: list[str] = []
    zw_hits: list[str] = []
    ctrl_hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in BIDI_OVERRIDE_CODEPOINTS:
            bidi_hits.append(f"U+{cp:04X}")
        elif cp in ZERO_WIDTH_CODEPOINTS:
            zw_hits.append(f"U+{cp:04X}")
        elif unicodedata.category(ch) == "Cc" and ch not in ("\n", "\r", "\t"):
            ctrl_hits.append(f"U+{cp:04X}")

    normalized = unicodedata.normalize("NFKC", text)
    # Distorsion NFKC mesurée par écart de caractères normalisés + caractères invisibles
    nfkc_delta = sum(1 for a, b in zip(text, normalized, strict=False) if a != b) + abs(
        len(text) - len(normalized)
    )
    mixed_script = _detect_mixed_script_confusable(normalized)

    anomaly_count = len(bidi_hits) + len(zw_hits) + len(ctrl_hits) + (1 if mixed_script else 0) + nfkc_delta
    denom = max(len(text), 1)
    mu = round(anomaly_count / denom, 6)

    reasons: list[str] = []
    if bidi_hits:
        reasons.append("BIDI_OVERRIDE_DETECTED")
    if mixed_script:
        reasons.append("MIXED_SCRIPT_CONFUSABLE")
    if ctrl_hits:
        reasons.append("CONTROL_CHAR_DETECTED")
    if mu > max_mu:
        reasons.append("MU_THRESHOLD_EXCEEDED")

    verdict = "IMPOSSIBLE" if reasons else ("QUARANTAINE" if zw_hits else "POSSIBLE")
    cleaned = "".join(
        ch
        for ch in normalized
        if ord(ch) not in BIDI_OVERRIDE_CODEPOINTS
        and ord(ch) not in ZERO_WIDTH_CODEPOINTS
        and not (unicodedata.category(ch) == "Cc" and ch not in ("\n", "\r", "\t"))
    )

    return {
        "verdict": verdict,
        "accepted": verdict == "POSSIBLE",
        "mu": mu,
        "max_mu": max_mu,
        "normalized_nfkc": normalized,
        "cleaned": cleaned,
        "bidi_hits": bidi_hits,
        "zero_width_hits": zw_hits,
        "control_hits": ctrl_hits,
        "mixed_script_confusable": mixed_script,
        "nfkc_delta": nfkc_delta,
        "reasons": reasons,
    }
