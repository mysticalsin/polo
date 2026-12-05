//! Cross-runtime compatibility tests pinning exact Node.js outputs from
//! `packages/shared/src/crypto/pii-field-cipher.ts` and
//! `apps/worker/src/agent/facts.ts`.

use polo_engine::crypto::{is_encrypted, MasterKey};
use polo_engine::evidence::{claim_value_hash, normalize_claim};

const MASTER_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ORG_ID: &str = "11111111-1111-1111-1111-111111111111";

#[test]
fn decrypts_legacy_node_pii_field_cipher_enc_v1_envelope_verbatim() {
    // Generated directly by Node.js `hkdfSync('sha256', master, Buffer.from(orgId, 'utf8'), 'pii-field-v1', 32)`
    // + `createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 })` matching `pii-field-cipher.ts`.
    let node_envelope =
        "enc:v1:obLD1OX2BxgpOktc:QCP1jSNg-9pUkr2Gnaf4zQ:suQX7HKmNg6PFBCTzViF-wb2IXIL3XwdOriDepE";

    let key = MasterKey::from_hex(MASTER_KEY_HEX).expect("valid key");
    assert!(is_encrypted(node_envelope));

    let plaintext = key
        .decrypt_pii_field(node_envelope, ORG_ID)
        .expect("Rust must decrypt legacy Node.js enc:v1 ciphertext verbatim");
    assert_eq!(plaintext, "tony.walteur@polo-presales.eu");
}

#[test]
fn matches_node_hmac_sha256_email_hash_verbatim() {
    let key = MasterKey::from_hex(MASTER_KEY_HEX).expect("valid key");
    let expected = "b6fd3413d2661655637a8045f0bfb73865078cc0c100fc36ffb6866fde716711";

    let actual = key
        .email_hash("  Tony.Walteur@Polo-PreSales.EU \n", ORG_ID)
        .expect("email hash");
    assert_eq!(actual, expected);
}

#[test]
fn matches_node_facts_ts_claim_normalization_and_sha256_hashes_verbatim() {
    let cases: [(&str, &str, &str); 6] = [
        (
            "We process data in the EU.",
            "we process data in the eu",
            "b1ca5e70dce3cf35c0091a888d9b028cb74ae37a526f814bc1a6000f68b22c32",
        ),
        (
            "We \u{201C}process\u{201D} data in the \u{FF25}\u{FF35}!",
            "we process data in the eu",
            "b1ca5e70dce3cf35c0091a888d9b028cb74ae37a526f814bc1a6000f68b22c32",
        ),
        (
            "EU/EEA",
            "eu eea",
            "3e007153981d9461cac628e46eeebb1a5985a2a8cefc54cc8746ecb2d677c6b5",
        ),
        (
            "co-operate",
            "co operate",
            "ced6d98c7d99c11c1239cf501f471ce837d4bc978eff31124e28030205dda24a",
        ),
        (
            "\u{2265} 99.5% uptime across AWS eu-west-1 \u{2014} GDPR Art. 28",
            "99 5 uptime across aws eu west 1 gdpr art 28",
            "8d18010bf4e247dff5359e035f639fcdb89f09e5816ab852412334d8793eb112",
        ),
        (
            "\u{0130}STANBUL & Caf\u{00E9} na\u{00EF}ve \u{2014} 100\u{20AC}",
            "i\u{0307}stanbul caf\u{00E9} na\u{00EF}ve 100",
            "a552d813e4d097246292f5296926374c8a19814fadae4e5a9ef782c4ee7e14b5",
        ),
    ];

    for (raw, expected_norm, expected_hash) in cases {
        assert_eq!(normalize_claim(raw), expected_norm, "norm mismatch for {raw:?}");
        assert_eq!(claim_value_hash(raw), expected_hash, "hash mismatch for {raw:?}");
    }
}

#[test]
fn rust_encrypted_envelope_decrypts_in_actual_pii_field_cipher_ts() {
    use std::path::PathBuf;
    use std::process::Command;

    let key = MasterKey::from_hex(MASTER_KEY_HEX).expect("valid key");
    let email = "bid.manager+eu@sovereign-cloud.fr";
    let phone = "+33 6 98 76 54 32";

    let enc_email = key.encrypt_pii_field(email, ORG_ID).expect("encrypt email");
    let enc_phone = key.encrypt_pii_field(phone, ORG_ID).expect("encrypt phone");
    let rust_email_hash = key.email_hash(email, ORG_ID).expect("email hash");

    // Locate repo root `packages/shared/src/crypto/pii-field-cipher.ts`
    let cipher_ts = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../packages/shared/src/crypto/pii-field-cipher.ts");
    assert!(
        cipher_ts.exists(),
        "expected pii-field-cipher.ts at {}",
        cipher_ts.display()
    );

    let script = r#"
      const cipherPath = process.argv[1];
      const orgId = process.argv[2];
      const encEmail = process.argv[3];
      const encPhone = process.argv[4];
      const plainEmail = process.argv[5];
      import(cipherPath).then(m => {
        const decEmail = m.decryptPiiField(encEmail, orgId, 'email');
        const decPhone = m.decryptPiiField(encPhone, orgId, 'phone');
        const nodeHash = m.hashPiiField(plainEmail, orgId);
        console.log(JSON.stringify({ decEmail, decPhone, nodeHash }));
      }).catch(err => {
        console.error(err);
        process.exit(1);
      });
    "#;

    let output = Command::new("node")
        .env("PII_ENCRYPTION_MASTER_KEY", MASTER_KEY_HEX)
        .arg("-e")
        .arg(script)
        .arg(cipher_ts.to_str().unwrap())
        .arg(ORG_ID)
        .arg(&enc_email)
        .arg(&enc_phone)
        .arg(email)
        .output()
        .expect("node executable must run");

    assert!(
        output.status.success(),
        "node verification failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON from node");
    assert_eq!(parsed["decEmail"], email);
    assert_eq!(parsed["decPhone"], phone);
    assert_eq!(parsed["nodeHash"], rust_email_hash);
}

#[test]
fn polo_engine_binary_refuses_to_boot_with_all_zero_or_missing_master_key() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_polo-engine");
    let valid_s2s = "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";

    // 1. All-zero key MUST fail loud with non-zero exit code (SEC-02 eliminated!)
    let zero_out = Command::new(bin)
        .env("PII_ENCRYPTION_MASTER_KEY", "0".repeat(64))
        .env("POLO_S2S_SECRET", valid_s2s)
        .env_remove("POLO_ENGINE_ALLOW_NO_CRYPTO")
        .output()
        .expect("spawn polo-engine");
    assert!(
        !zero_out.status.success(),
        "polo-engine MUST refuse to boot with an all-zero master key"
    );

    // 2. Missing key without explicit opt-out MUST fail loud
    let missing_out = Command::new(bin)
        .env_remove("PII_ENCRYPTION_MASTER_KEY")
        .env("POLO_S2S_SECRET", valid_s2s)
        .env_remove("POLO_ENGINE_ALLOW_NO_CRYPTO")
        .output()
        .expect("spawn polo-engine");
    assert!(
        !missing_out.status.success(),
        "polo-engine MUST refuse to boot when PII_ENCRYPTION_MASTER_KEY is missing"
    );
}

#[test]
fn polo_engine_binary_refuses_to_boot_with_missing_or_weak_s2s_secret() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_polo-engine");

    // 1. Missing POLO_S2S_SECRET MUST fail closed
    let missing = Command::new(bin)
        .env("PII_ENCRYPTION_MASTER_KEY", MASTER_KEY_HEX)
        .env_remove("POLO_S2S_SECRET")
        .output()
        .expect("spawn polo-engine");
    assert!(
        !missing.status.success(),
        "polo-engine MUST refuse to boot when POLO_S2S_SECRET is missing"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&missing.stdout),
        String::from_utf8_lossy(&missing.stderr)
    );
    assert!(
        combined.contains("POLO_S2S_SECRET"),
        "expected clear POLO_S2S_SECRET error diagnostic, got: {combined}"
    );

    // 2. Empty, short, all-zero, and weak placeholders MUST all fail closed without leaking the secret
    let all_zero_64 = "0".repeat(64);
    let short_secret = "too-short-secret-value-12345";
    for bad_secret in [
        "",
        short_secret,
        all_zero_64.as_str(),
        "change-me-in-production",
        "changeme",
        "secret",
        "default",
        "development",
        "polo-dev-secret",
    ] {
        let out = Command::new(bin)
            .env("PII_ENCRYPTION_MASTER_KEY", MASTER_KEY_HEX)
            .env("POLO_S2S_SECRET", bad_secret)
            .output()
            .expect("spawn polo-engine");
        assert!(
            !out.status.success(),
            "polo-engine MUST refuse to boot with weak/invalid POLO_S2S_SECRET ({bad_secret:?})"
        );
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            logs.contains("POLO_S2S_SECRET"),
            "expected POLO_S2S_SECRET diagnostic for {bad_secret:?}, got: {logs}"
        );
        if bad_secret == short_secret {
            assert!(
                !logs.contains(short_secret),
                "startup error MUST NOT leak secret value in logs: {logs}"
            );
        }
    }
}

#[test]
fn s2s_hmac_matches_odoo_python_canonical_signature_verbatim() {
    use polo_engine::crypto::S2sSecret;
    use std::process::Command;

    let raw_secret = "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";
    let ts: i64 = 1_760_000_123;
    let method = "POST";
    let path = "/v1/crypto/decrypt";
    let body = br#"{"ciphertext":"enc:v1:abc:def:ghi","org_id":"company-7"}"#;

    let secret = S2sSecret::from_raw(raw_secret).expect("valid S2S secret");
    let rust_sig = secret.sign_request(ts, method, path, body);

    let py = r#"
import hashlib, hmac, sys
secret, ts, method, path, body = sys.argv[1:6]
payload = f"{int(ts)}.{method.upper()}.{path}.".encode("utf-8") + body.encode("utf-8")
print("sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest())
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(py)
        .arg(raw_secret)
        .arg(ts.to_string())
        .arg(method)
        .arg(path)
        .arg(std::str::from_utf8(body).unwrap())
        .output()
        .expect("python3 must run");
    assert!(
        output.status.success(),
        "python3 failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let py_sig = String::from_utf8(output.stdout).unwrap().trim().to_string();
    assert_eq!(rust_sig, py_sig);
    assert!(secret
        .verify_hmac(&ts.to_string(), &py_sig, method, path, body, ts)
        .is_ok());
}
