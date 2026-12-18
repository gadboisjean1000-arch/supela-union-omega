#![forbid(unsafe_code)]

mod lattice;
mod sha256;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use lattice::{verify_all_axioms, ProbeCode};
use sha256::sha256_hex;

/// Extrait un dictionnaire plat clé -> valeur string depuis un objet JSON minimal.
fn extract_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    parse_json_string(rest).map(|(s, _)| s)
}

fn parse_json_string(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] != b'"' {
        return None;
    }
    let mut out = String::new();
    let mut i = 1;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                _ => return None,
            }
            i += 1;
        } else if ch == b'"' {
            return Some((out, i + 1));
        } else {
            let slice = std::str::from_utf8(&bytes[i..]).ok()?;
            let c = slice.chars().next()?;
            out.push(c);
            i += c.len_utf8();
        }
    }
    None
}

fn extract_files_map(json: &str) -> Option<BTreeMap<String, String>> {
    let key = "\"files\"";
    let idx = json.find(key)?;
    let rest = json[idx + key.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let mut pos = if rest.starts_with('{') {
        1
    } else {
        return None;
    };
    let mut map = BTreeMap::new();
    loop {
        let sub = rest[pos..].trim_start();
        pos = rest.len() - sub.len();
        if sub.starts_with('}') {
            return Some(map);
        }
        let (k, k_used) = parse_json_string(sub)?;
        pos += k_used;
        let sub = rest[pos..].trim_start();
        pos = rest.len() - sub.len();
        if !sub.starts_with(':') {
            return None;
        }
        pos += 1;
        let sub = rest[pos..].trim_start();
        pos = rest.len() - sub.len();
        let (v, v_used) = parse_json_string(sub)?;
        pos += v_used;
        map.insert(k, v);
        let sub = rest[pos..].trim_start();
        pos = rest.len() - sub.len();
        if sub.starts_with(',') {
            pos += 1;
        } else if sub.starts_with('}') {
            return Some(map);
        } else {
            return None;
        }
    }
}

fn compute_bundle_sha256(files: &BTreeMap<String, String>) -> String {
    let mut canonical = String::from("{");
    for (idx, (k, v)) in files.iter().enumerate() {
        if idx > 0 {
            canonical.push(',');
        }
        canonical.push('"');
        canonical.push_str(k);
        canonical.push_str("\":\"");
        canonical.push_str(v);
        canonical.push('"');
    }
    canonical.push('}');
    sha256_hex(canonical.as_bytes())
}

fn verify_registry_jsonl(path: &Path) -> Result<usize, (ProbeCode, String)> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            return Err((
                ProbeCode::SondeInexecutable,
                format!("Registre illisible ({}): {}", path.display(), e),
            ));
        }
    };
    let mut prev_hash = "0".repeat(64);
    let mut count = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_prev = match extract_string_field(trimmed, "prev_entry_sha256") {
            Some(p) => p,
            None => {
                return Err((
                    ProbeCode::DigestDivergent,
                    format!("Ligne {} sans prev_entry_sha256", count),
                ));
            }
        };
        if line_prev != prev_hash {
            return Err((
                ProbeCode::DigestDivergent,
                format!(
                    "Rupture chaîne append-only ligne {}: attendu {}, observé {}",
                    count, prev_hash, line_prev
                ),
            ));
        }
        let claimed_entry_hash = match extract_string_field(trimmed, "entry_sha256") {
            Some(h) if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) => h,
            _ => {
                return Err((
                    ProbeCode::DigestDivergent,
                    format!("Ligne {} entry_sha256 invalide", count),
                ));
            }
        };
        let bundle = match extract_string_field(trimmed, "bundle_sha256") {
            Some(h) if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) => h,
            _ => {
                return Err((
                    ProbeCode::DigestDivergent,
                    format!("Ligne {} bundle_sha256 invalide", count),
                ));
            }
        };
        let mmr = match extract_string_field(trimmed, "unified_mmr_root") {
            Some(h) if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) => h,
            _ => {
                return Err((
                    ProbeCode::DigestDivergent,
                    format!("Ligne {} unified_mmr_root invalide", count),
                ));
            }
        };
        let recomputed = sha256_hex(format!("{}|{}|{}", line_prev, bundle, mmr).as_bytes());
        if recomputed != claimed_entry_hash {
            return Err((
                ProbeCode::DigestDivergent,
                format!(
                    "Divergence entry_sha256 ligne {}: recalculé {}, déclaré {}",
                    count, recomputed, claimed_entry_hash
                ),
            ));
        }
        prev_hash = claimed_entry_hash;
        count += 1;
    }
    if count == 0 {
        return Err((
            ProbeCode::SondeInexecutable,
            "Registre vide (0_vide != 0_vert)".to_string(),
        ));
    }
    Ok(count)
}

fn exit_with(code: ProbeCode, msg: &str) -> ExitCode {
    match code {
        ProbeCode::DigestConcordant => println!("{}", msg),
        _ => eprintln!("{}", msg),
    }
    ExitCode::from(code as u8)
}

fn main() -> ExitCode {
    if !verify_all_axioms() {
        return exit_with(
            ProbeCode::DigestDivergent,
            "[RUST-VERIFIER] ECHEC axiomes treillis / Pi0 / P02-P04",
        );
    }

    let args: Vec<String> = env::args().collect();
    let mut manifest_path: Option<String> = None;
    let mut registry_path: Option<String> = None;
    let mut root_path: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" if i + 1 < args.len() => {
                manifest_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--registry" if i + 1 < args.len() => {
                registry_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--root" if i + 1 < args.len() => {
                root_path = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                return exit_with(
                    ProbeCode::SondeInexecutable,
                    "Usage: supela-union-verifier --manifest <path> --registry <path> --root <dir>",
                );
            }
        }
    }

    let (mp, rp, rootp) = match (manifest_path, registry_path, root_path) {
        (Some(m), Some(r), Some(d)) => (m, r, d),
        _ => {
            return exit_with(
                ProbeCode::SondeInexecutable,
                "[RUST-VERIFIER] SONDE_INEXECUTABLE: arguments manquants (0_vide != 0_vert)",
            );
        }
    };

    let manifest_text = match fs::read_to_string(&mp) {
        Ok(t) => t,
        Err(e) => {
            return exit_with(
                ProbeCode::SondeInexecutable,
                &format!("[RUST-VERIFIER] SONDE_INEXECUTABLE manifeste: {}", e),
            );
        }
    };

    let expected_bundle = match extract_string_field(&manifest_text, "bundle_sha256") {
        Some(h) => h,
        None => {
            return exit_with(
                ProbeCode::DigestDivergent,
                "[RUST-VERIFIER] bundle_sha256 absent du manifeste",
            );
        }
    };

    let files = match extract_files_map(&manifest_text) {
        Some(m) if !m.is_empty() => m,
        _ => {
            return exit_with(
                ProbeCode::SondeInexecutable,
                "[RUST-VERIFIER] Liste files vide ou invalide (0_vide != 0_vert)",
            );
        }
    };

    let root = Path::new(&rootp);
    for (rel, expected_hash) in &files {
        let full = root.join(rel);
        let bytes = match fs::read(&full) {
            Ok(b) => b,
            Err(e) => {
                return exit_with(
                    ProbeCode::SondeInexecutable,
                    &format!("[RUST-VERIFIER] Fichier absent ou illisible {}: {}", rel, e),
                );
            }
        };
        let actual = sha256_hex(&bytes);
        if &actual != expected_hash {
            return exit_with(
                ProbeCode::DigestDivergent,
                &format!(
                    "[RUST-VERIFIER] DIGEST_DIVERGENT sur {}: attendu {}, observé {}",
                    rel, expected_hash, actual
                ),
            );
        }
    }

    let recomputed_bundle = compute_bundle_sha256(&files);
    if recomputed_bundle != expected_bundle {
        return exit_with(
            ProbeCode::DigestDivergent,
            &format!(
                "[RUST-VERIFIER] bundle_sha256 divergent: attendu {}, observé {}",
                expected_bundle, recomputed_bundle
            ),
        );
    }

    let reg_count = match verify_registry_jsonl(Path::new(&rp)) {
        Ok(c) => c,
        Err((code, msg)) => {
            return exit_with(code, &format!("[RUST-VERIFIER] {}", msg));
        }
    };

    exit_with(
        ProbeCode::DigestConcordant,
        &format!(
            "[RUST-VERIFIER] VERIFIED_OK | files={} | bundle_sha256={} | registry_entries={} | axioms=PASS",
            files.len(),
            recomputed_bundle,
            reg_count
        ),
    )
}
