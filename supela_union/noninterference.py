"""Non-interférence de Goguen–Meseguer (Zéro Absolu), audit statique PS1 et PID exact (CTO-11)."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_sha256

# Motifs interdits dans tools/zero-absolu.ps1 (appels réseau/DNS sortants ou failles connues)
_FORBIDDEN_PS1_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"GetHostAddresses", "OUTBOUND_DNS_GETHOSTADDRESSES"),
    (r"Resolve-DnsName", "OUTBOUND_DNS_RESOLVE_DNSNAME"),
    (r"Invoke-WebRequest|\biwr\b", "OUTBOUND_HTTP_IWR"),
    (r"Invoke-RestMethod|\birm\b", "OUTBOUND_HTTP_IRM"),
    (r"Net\.WebClient", "OUTBOUND_WEBCLIENT"),
    (r"TcpClient|UdpClient", "OUTBOUND_SOCKET_CLIENT"),
    (r"Start-BitsTransfer", "OUTBOUND_BITS_TRANSFER"),
    (r"(?im)^\s*(?:curl|wget)(?:\.exe)?\s+", "OUTBOUND_CURL_WGET"),
    (r"\$blockedAny\b", "FAIL_OPEN_BLOCKED_ANY_PATTERN"),
    (r"Get-DnsClientNrptRule[^\r\n]*-Namespace\b", "BROKEN_PS51_NRPT_NAMESPACE_PARAM"),
    (r"New-NetFirewallRule[^\r\n]*-RemoteAddress\s+\$domain\b", "FQDN_IN_FIREWALL_REMOTE_ADDRESS"),
)

_REQUIRED_PS1_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"function\s+Test-IsAdmin\b", "ADMIN_CHECK_PRESENT"),
    (r"\$allBlocked\s*=\s*\$true", "FAIL_CLOSED_ALL_BLOCKED"),
    (r'Add-HostsSinkholeEntry\s+-Address\s+"0\.0\.0\.0"', "HOSTS_IPV4_SINKHOLE"),
    (r'Add-HostsSinkholeEntry\s+-Address\s+"::"', "HOSTS_IPV6_SINKHOLE"),
    (r"Clear-DnsClientCache\b", "DNS_CACHE_FLUSH"),
    (r"IsLoopback\s*\(", "LOOPBACK_GUARD"),
    (r"\bexit\s+1\b", "FAIL_CLOSED_EXIT_1"),
)


@dataclass(frozen=True)
class NonIntrusiveEchoModel:
    """Modèle d'écho strictement receive-only (Z1/Z2) : aucune donnée locale dans la sortie."""

    def process_echo(
        self,
        payload: str,
        *,
        local_context: Mapping[str, str],
        local_timestamp: str,
    ) -> dict[str, str]:
        # Intentionnellement indépendant de local_context et local_timestamp (non-interférence)
        _ = (local_context, local_timestamp)
        return {
            "Payload": payload,
            "LocalTag": "NON_INTRUSIVE_ECHO",
            "Channel": "RECEIVE_ONLY",
        }


def verify_zero_absolu_noninterference(
    payloads: Sequence[str],
    contexts: Sequence[Mapping[str, str]],
    timestamps: Sequence[str],
) -> dict[str, Any]:
    """Vérifie I(U; E_out) = 0 et f_echo(u1, m) == f_echo(u2, m) pour tous contextes/horloges."""
    if not payloads or not contexts or not timestamps:
        raise ValueError("payloads, contexts, and timestamps must be non-empty")

    model = NonIntrusiveEchoModel()
    invariant = True
    # Joint empirical distribution (u_idx, out_hash) conditioned on each payload
    max_mi = 0.0
    total_checks = 0
    for payload in payloads:
        ref = model.process_echo(
            payload, local_context=contexts[0], local_timestamp=timestamps[0]
        )
        ref_hash = canonical_sha256(ref)
        pairs: dict[tuple[int, str], int] = {}
        u_counts: dict[int, int] = {}
        o_counts: dict[str, int] = {}
        n = 0
        for u_idx, ctx in enumerate(contexts):
            for ts in timestamps:
                out = model.process_echo(payload, local_context=ctx, local_timestamp=ts)
                out_hash = canonical_sha256(out)
                if out_hash != ref_hash:
                    invariant = False
                pairs[(u_idx, out_hash)] = pairs.get((u_idx, out_hash), 0) + 1
                u_counts[u_idx] = u_counts.get(u_idx, 0) + 1
                o_counts[out_hash] = o_counts.get(out_hash, 0) + 1
                n += 1
                total_checks += 1
        mi = 0.0
        for (u_idx, out_hash), count in pairs.items():
            p_uo = count / n
            p_u = u_counts[u_idx] / n
            p_o = o_counts[out_hash] / n
            mi += p_uo * math.log2(p_uo / (p_u * p_o))
        max_mi = max(max_mi, abs(mi))

    return {
        "non_interference_holds": invariant and max_mi == 0.0,
        "mutual_information_u_eout_bits": max_mi,
        "total_checks": total_checks,
        "establishes_truth": False,
    }


def _strip_ps1_comments(ps1_text: str) -> str:
    """Retire les commentaires # de PowerShell pour réduire les faux positifs."""
    cleaned_lines: list[str] = []
    for line in ps1_text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def audit_zero_absolu_ps1(ps1_text: str) -> dict[str, Any]:
    """Audit statique strict de tools/zero-absolu.ps1 (zéro appel réseau, fail-closed réel)."""
    code_only = _strip_ps1_comments(ps1_text)
    violations: list[str] = []
    for pattern, code in _FORBIDDEN_PS1_PATTERNS:
        if re.search(pattern, code_only):
            violations.append(code)

    present_controls: dict[str, bool] = {}
    missing_controls: list[str] = []
    for pattern, label in _REQUIRED_PS1_PATTERNS:
        ok = re.search(pattern, code_only) is not None
        present_controls[label] = ok
        if not ok:
            missing_controls.append(label)

    # Vérification anti-backtick FQDN sur New-NetFirewallRule -RemoteAddress
    fw_fqdn = re.search(
        r"New-NetFirewallRule[\s\S]{0,400}?-RemoteAddress\s+\$domain\b", code_only
    )
    if fw_fqdn and "FQDN_IN_FIREWALL_REMOTE_ADDRESS" not in violations:
        violations.append("FQDN_IN_FIREWALL_REMOTE_ADDRESS")

    passed = not violations and not missing_controls
    return {
        "passed": passed,
        "violations": sorted(set(violations)),
        "missing_controls": missing_controls,
        "present_controls": present_controls,
        "zero_outbound_static_ok": not any(v.startswith("OUTBOUND_") for v in violations),
        "fail_closed_static_ok": (
            "FAIL_OPEN_BLOCKED_ANY_PATTERN" not in violations
            and present_controls.get("FAIL_CLOSED_ALL_BLOCKED", False)
            and present_controls.get("FAIL_CLOSED_EXIT_1", False)
        ),
        "establishes_windows_runtime_execution": False,
    }


def validate_distribution(dist: Mapping[Any, float], *, tol: float = 1e-9) -> dict[Any, float]:
    """Valide une distribution discrète (p >= 0, finie, somme = 1)."""
    if not dist:
        raise ValueError("INVALID_DISTRIBUTION: empty")
    total = 0.0
    out: dict[Any, float] = {}
    for k, v in dist.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"INVALID_DISTRIBUTION: non-numeric probability for {k!r}")
        fv = float(v)
        if not math.isfinite(fv) or fv < 0.0:
            raise ValueError(f"INVALID_DISTRIBUTION: invalid probability {fv!r} for {k!r}")
        out[k] = fv
        total += fv
    if abs(total - 1.0) > tol:
        raise ValueError(f"INVALID_DISTRIBUTION: probabilities sum to {total}, expected 1.0")
    return out


def shannon_entropy(probs: Mapping[Any, float]) -> float:
    """Entropie de Shannon H(X) en bits."""
    clean = validate_distribution(probs)
    return -sum(p * math.log2(p) for p in clean.values() if p > 0.0)


def kl_divergence(p: Mapping[Any, float], q: Mapping[Any, float]) -> float:
    """Divergence D_KL(P || Q) en bits (fail-closed si support de P hors Q)."""
    cp = validate_distribution(p)
    cq = validate_distribution(q)
    total = 0.0
    for k, pk in cp.items():
        if pk == 0.0:
            continue
        qk = cq.get(k, 0.0)
        if qk <= 0.0:
            raise ValueError(f"KL_SUPPORT_MISMATCH: missing support for outcome {k!r}")
        total += pk * math.log2(pk / qk)
    return max(0.0, total)


def jensen_shannon_divergence(p: Mapping[Any, float], q: Mapping[Any, float]) -> float:
    """Divergence de Jensen-Shannon JSD(P || Q) ∈ [0, 1] bit."""
    cp = validate_distribution(p)
    cq = validate_distribution(q)
    keys = set(cp) | set(cq)
    mid = {k: 0.5 * (cp.get(k, 0.0) + cq.get(k, 0.0)) for k in keys}
    return 0.5 * kl_divergence(cp, mid) + 0.5 * kl_divergence(cq, mid)


def _mutual_info(joint_xy: Mapping[tuple[str, str], float]) -> float:
    px: dict[str, float] = {}
    py: dict[str, float] = {}
    for (x, y), p in joint_xy.items():
        px[x] = px.get(x, 0.0) + p
        py[y] = py.get(y, 0.0) + p
    mi = 0.0
    for (x, y), p in joint_xy.items():
        if p > 0.0:
            mi += p * math.log2(p / (px[x] * py[y]))
    return max(0.0, mi)


def _specific_info(joint_xy: Mapping[tuple[str, str], float], target_y: str) -> float:
    """Information spécifique I_spec(X; Y=y) de Williams–Beer."""
    px: dict[str, float] = {}
    py = 0.0
    for (x, y), p in joint_xy.items():
        px[x] = px.get(x, 0.0) + p
        if y == target_y:
            py += p
    if py <= 0.0:
        return 0.0
    total = 0.0
    for (x, y), p in joint_xy.items():
        if y != target_y or p <= 0.0:
            continue
        p_x_given_y = p / py
        total += p_x_given_y * math.log2(p_x_given_y / px[x])
    return max(0.0, total)


def compute_exact_pid(
    joint_dist: Mapping[tuple[str, str, str], float],
    *,
    conditions: Mapping[str, Any],
    conditions_a: Mapping[str, Any] | None = None,
    conditions_b: Mapping[str, Any] | None = None,
    eps: float = 1e-9,
) -> dict[str, Any]:
    """Décomposition partielle de l'information (PID Williams–Beer) exacte sous conditions C identiques.

    IMPORTANT (CTO-11) : establishes_truth vaut TOUJOURS False.
    """
    ca = conditions if conditions_a is None else conditions_a
    cb = conditions if conditions_b is None else conditions_b
    hc = canonical_sha256(dict(conditions))
    hca = canonical_sha256(dict(ca))
    hcb = canonical_sha256(dict(cb))
    if not (hc == hca == hcb):
        raise ValueError(
            f"CONDITIONS_MISMATCH: C={hc[:12]} C_A={hca[:12]} C_B={hcb[:12]}"
        )

    clean = validate_distribution(joint_dist)
    for key in clean:
        if not isinstance(key, tuple) or len(key) != 3:
            raise ValueError("joint_dist keys must be (a, b, y) 3-tuples")

    pa: dict[str, float] = {}
    pb: dict[str, float] = {}
    py: dict[str, float] = {}
    pab: dict[tuple[str, str], float] = {}
    pay: dict[tuple[str, str], float] = {}
    pby: dict[tuple[str, str], float] = {}
    paby: dict[tuple[tuple[str, str], str], float] = {}

    for (a, b, y), p in clean.items():
        pa[a] = pa.get(a, 0.0) + p
        pb[b] = pb.get(b, 0.0) + p
        py[y] = py.get(y, 0.0) + p
        pab[(a, b)] = pab.get((a, b), 0.0) + p
        pay[(a, y)] = pay.get((a, y), 0.0) + p
        pby[(b, y)] = pby.get((b, y), 0.0) + p
        paby[((a, b), y)] = paby.get(((a, b), y), 0.0) + p

    h_y = shannon_entropy(py)
    i_a_y = _mutual_info(pay)
    i_b_y = _mutual_info(pby)
    i_ab_y = _mutual_info(paby)  # type: ignore[arg-type]
    i_a_b = _mutual_info(pab)
    i_b_y_given_a = max(0.0, i_ab_y - i_a_y)
    i_a_y_given_b = max(0.0, i_ab_y - i_b_y)

    # Williams–Beer I_min redundancy
    redundancy = sum(
        p_y * min(_specific_info(pay, y), _specific_info(pby, y))
        for y, p_y in py.items()
        if p_y > 0.0
    )
    unique_a = i_a_y - redundancy
    unique_b = i_b_y - redundancy
    synergy = i_ab_y - i_a_y - i_b_y + redundancy

    relational_surplus = i_ab_y - max(i_a_y, i_b_y)
    net_synergy = i_ab_y - (i_a_y + i_b_y)

    signals: list[str] = []
    if i_b_y_given_a <= eps and i_a_b > eps:
        signals.append("ZERO_MARGINAL_INFORMATION_GAIN")

    return {
        "conditions_sha256": hc,
        "h_y_bits": round(h_y, 12),
        "i_a_y_bits": round(i_a_y, 12),
        "i_b_y_bits": round(i_b_y, 12),
        "i_ab_y_bits": round(i_ab_y, 12),
        "i_a_b_bits": round(i_a_b, 12),
        "i_b_y_given_a_bits": round(i_b_y_given_a, 12),
        "i_a_y_given_b_bits": round(i_a_y_given_b, 12),
        "redundancy_imin_bits": round(redundancy, 12),
        "unique_a_bits": round(unique_a, 12),
        "unique_b_bits": round(unique_b, 12),
        "synergy_bits": round(synergy, 12),
        "relational_surplus_bits": round(relational_surplus, 12),
        "net_synergy_bits": round(net_synergy, 12),
        "signals_p3": signals,
        "establishes_truth": False,
        "human_arbitration_required": True,
    }
