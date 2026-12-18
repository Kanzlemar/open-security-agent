"""Build a prioritized NIST IR 8547 / UK NCSC / CNSA 2.0 Post-Quantum Migration Plan from local evidence.

Combines production crypto_inventory, crypto_misuse signals, optional normalized handshake-evidence@1
transcripts, and optional x509-evidence@1 certificate reports into 5 ordered migration waves.
"""
from . import crypto_evidence, crypto_inventory

SCHEMA = "open-security-agent/pqc-migration-plan@1"
KEX_ALGS = frozenset({"X25519", "ECDH", "Diffie-Hellman", "RSA", "ElGamal", "Elliptic curve"})
SIG_ALGS = frozenset({"ECDSA", "EdDSA", "DSA", "RSA"})


def build_pqc_plan(scope, *, handshake_reports=(), x509_reports=(), max_files=None):
    """Produce a 5-wave post-quantum readiness and migration plan for a scoped repository."""
    inv = crypto_inventory.inventory_directory(scope, max_files=max_files, production_only=True)

    wave_0 = []  # Immediate: classical misuse & lexical classically-weak candidates to verify
    wave_1 = []  # Priority 1 (by 2030/2031): HNDL key establishment
    wave_2 = []  # Priority 2: Pre-standard Kyber/Dilithium/SPHINCS+ & liboqs prototyping
    wave_3 = []  # Priority 3 (by 2035): Classical signatures & certs valid past 2030/2035
    wave_4 = []  # Priority 4: Runtime / library PQC version floors

    confirmed_misuse_count = 0
    weak_primitive_candidate_count = 0

    for file_entry in inv["files"]:
        path = file_entry["path"]
        for cand in file_entry.get("candidates", []):
            cls = cand["class"]
            alg = cand["algorithm"]
            item = {"path": path, "line": cand["line"], "algorithm": alg, "class": cls}
            if cls == "classically-weak":
                weak_primitive_candidate_count += 1
                wave_0.append({
                    "path": path,
                    "line": cand["line"],
                    "algorithm": alg,
                    "class": "classically-weak-candidate",
                })
            elif cls == "pre-standard-post-quantum":
                wave_2.append(item)
            elif cls == "quantum-vulnerable":
                if alg in KEX_ALGS:
                    wave_1.append(item)
                if alg in SIG_ALGS:
                    wave_3.append(item)
        for mis in file_entry.get("misuse_signals", []):
            if "signal" not in mis:
                continue
            confirmed_misuse_count += 1
            wave_0.append({
                "path": path,
                "line": mis.get("line"),
                "signal": mis.get("signal"),
                "cwe": mis.get("cwe"),
                "class": "crypto-misuse",
            })

    for sig in inv.get("runtime_signals", []):
        if sig.get("status") == "prototyping-only":
            wave_2.append(sig)
        else:
            wave_4.append(sig)

    verified_pqc_handshakes = 0
    for idx, hs in enumerate(handshake_reports):
        if hs.get("schema") != crypto_evidence.HANDSHAKE_SCHEMA:
            raise ValueError(f"Expected {crypto_evidence.HANDSHAKE_SCHEMA} in handshake_reports[{idx}]")
        if hs.get("pqc_key_exchange_verified"):
            verified_pqc_handshakes += 1
        elif hs.get("key_exchange_posture") == "pre-standard-pqc":
            wave_2.append({
                "source": hs.get("source"),
                "source_sha256": hs.get("source_sha256"),
                "negotiated_key_exchange": hs.get("negotiated_key_exchange"),
                "class": "pre-standard-handshake",
            })
        else:
            wave_1.append({
                "source": hs.get("source"),
                "source_sha256": hs.get("source_sha256"),
                "key_exchange_posture": hs.get("key_exchange_posture"),
                "class": "classical-or-unverified-handshake",
            })
        for warn in hs.get("warnings", []):
            if warn.startswith(("legacy-protocol:", "weak-cipher:", "short-rsa-key")):
                confirmed_misuse_count += 1
                wave_0.append({"source": hs.get("source"), "warning": warn, "class": "handshake-weakness"})

    certs_past_2035 = 0
    for idx, cert_report in enumerate(x509_reports):
        if cert_report.get("schema") != crypto_evidence.X509_SCHEMA:
            raise ValueError(f"Expected {crypto_evidence.X509_SCHEMA} in x509_reports[{idx}]")
        for cert in cert_report.get("certificates", []):
            if cert.get("pqc_status") == "classically-weak":
                confirmed_misuse_count += 1
                wave_0.append({
                    "cert_sha256": cert.get("cert_sha256"),
                    "signature_algorithm": cert.get("signature_algorithm"),
                    "key_bits": cert.get("key_bits"),
                    "class": "weak-x509-cert",
                })
            elif cert.get("pqc_status") == "quantum-vulnerable" and (cert.get("valid_past_2030") or cert.get("valid_past_2035")):
                if cert.get("valid_past_2035"):
                    certs_past_2035 += 1
                wave_3.append({
                    "cert_sha256": cert.get("cert_sha256"),
                    "public_key_algorithm": cert.get("public_key_algorithm"),
                    "not_after": cert.get("not_after"),
                    "valid_past_2030": cert.get("valid_past_2030"),
                    "valid_past_2035": cert.get("valid_past_2035"),
                    "class": "long-lived-quantum-vulnerable-cert",
                })

    has_pqc_in_code = any(k in inv["by_class"] for k in ("post-quantum", "hybrid-key-exchange", "hybrid-signature"))
    if confirmed_misuse_count > 0:
        tier = "classical-misuse-detected"
    elif wave_1 or wave_2 or certs_past_2035 > 0:
        tier = "migration-required"
    elif verified_pqc_handshakes > 0 and not wave_3 and not wave_4:
        tier = "pqc-handshake-evidenced"
    elif has_pqc_in_code or verified_pqc_handshakes > 0:
        tier = "hybrid-transition"
    elif wave_3 or wave_4:
        tier = "migration-required"
    elif weak_primitive_candidate_count > 0:
        tier = "weak-primitives-to-review"
    else:
        tier = "no-asymmetric-detected"

    return {
        "schema": SCHEMA,
        "manifest_sha256": inv["manifest_sha256"],
        "complete": inv["complete"],
        "files_scanned": inv["files_scanned"],
        "readiness_tier": tier,
        "confirmed_misuse_count": confirmed_misuse_count,
        "weak_primitive_candidate_count": weak_primitive_candidate_count,
        "verified_pqc_handshakes": verified_pqc_handshakes,
        "standards_alignment": ["NIST IR 8547 (2030/2035)", "FIPS 203/204/205", "UK NCSC (2028/2031/2035)", "NSA CNSA 2.0"],
        "wave_counts": {
            "wave_0_immediate_misuse_and_broken": len(wave_0),
            "wave_1_hndl_key_exchange_by_2030": len(wave_1),
            "wave_2_pre_standard_and_prototyping": len(wave_2),
            "wave_3_signatures_and_pki_by_2035": len(wave_3),
            "wave_4_runtime_upgrades": len(wave_4),
        },
        "waves": {
            "wave_0_immediate_misuse_and_broken": wave_0[:200],
            "wave_1_hndl_key_exchange_by_2030": wave_1[:200],
            "wave_2_pre_standard_and_prototyping": wave_2[:200],
            "wave_3_signatures_and_pki_by_2035": wave_3[:200],
            "wave_4_runtime_upgrades": wave_4[:200],
        },
        "basis": "Combines production-only repository cryptographic inventory, misuse signals, and optional normalized "
                 "handshake/X.509 reports. Lexical weak-hash candidates (e.g. MD5 cache keys) are listed for call-site "
                 "review without triggering classical-misuse-detected.",
    }
