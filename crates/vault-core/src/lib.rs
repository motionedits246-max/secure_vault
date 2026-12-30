pub mod audit;
pub mod auth_state;
pub mod crypto;
pub mod error;
pub mod recovery;
pub mod shamir;
pub mod vault;

pub use audit::{AuditEntry, AuditLog};
pub use crypto::Argon2Params;
pub use error::{VaultError, VaultResult};
pub use recovery::{generate_recovery_bundle, parse_recovery_phrase, parse_shamir_shares, RecoveryBundle};
pub use shamir::{combine_shares, split_secret, ShamirShare};
pub use vault::{
    init_vault, load_header, sanitize_rel_path, unlock_with_password,
    unlock_with_recovery_phrase, unlock_with_shamir_shares, unlock_with_unsealed_platform_kek,
    InitResult, ManifestEntry, UnlockedVault, VaultHeader, VisibilityMode, AUDIT_FILE, DATA_DIR,
    HEADER_FILE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("vaultguard_test_{name}_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn shamir_2_of_3_reconstructs_and_rejects_bad_inputs() {
        let secret = crypto::random_bytes::<32>();
        let shares = split_secret(&secret, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);

        // Any 2-of-3 pair must recover the exact secret
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let rec = combine_shares(&[shares[a].clone(), shares[b].clone()]).unwrap();
            assert_eq!(rec.as_slice(), &secret);
        }

        // Single share must fail
        assert!(combine_shares(&[shares[0].clone()]).is_err());

        // Duplicate share must fail
        assert!(combine_shares(&[shares[0].clone(), shares[0].clone()]).is_err());

        // Encoded round-trip
        let enc0 = shares[0].to_encoded();
        let enc2 = shares[2].to_encoded();
        let dec0 = ShamirShare::from_encoded(&enc0).unwrap();
        let dec2 = ShamirShare::from_encoded(&enc2).unwrap();
        assert_eq!(combine_shares(&[dec0, dec2]).unwrap().as_slice(), &secret);
    }

    #[test]
    fn full_mode_b_lifecycle_password_recovery_shamir_and_rotation() {
        let dir = temp_dir("lifecycle");
        let init = init_vault(
            &dir,
            b"Strong!Passw0rd#2026",
            Argon2Params::fast_for_tests(),
            "test-admin",
        )
        .unwrap();
        assert_eq!(init.header.mode, VisibilityMode::ModeBConcealed);
        assert_eq!(
            init.recovery_bundle.mnemonic_24_words.split_whitespace().count(),
            24
        );

        // Wrong password fails
        assert!(unlock_with_password(&dir, b"WrongPassw0rd!", "attacker").is_err());

        // Correct password unlocks
        let mut v = unlock_with_password(&dir, b"Strong!Passw0rd#2026", "admin").unwrap();
        let secret_data = b"top secret financial report 2026\n".repeat(4000); // spans multiple 64 KiB chunks
        let entry = v.put_file("docs/secret_report.txt", &secret_data, "admin").unwrap();

        // Confirm Mode B concealment: original filename must NOT appear on disk under data/
        for f in fs::read_dir(dir.join(DATA_DIR)).unwrap() {
            let name = f.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains("secret_report"));
            assert!(!name.contains("docs"));
        }

        assert_eq!(v.read_entry("docs/secret_report.txt").unwrap().as_slice(), secret_data.as_slice());

        // Tamper with one byte of ciphertext blob -> must fail authentication
        let blob_path = dir.join(DATA_DIR).join(&entry.blob_name);
        let mut blob_bytes = fs::read(&blob_path).unwrap();
        let mid = blob_bytes.len() / 2;
        blob_bytes[mid] ^= 0xFF;
        fs::write(&blob_path, &blob_bytes).unwrap();
        assert!(v.read_entry("docs/secret_report.txt").is_err());
        // Restore
        blob_bytes[mid] ^= 0xFF;
        fs::write(&blob_path, &blob_bytes).unwrap();
        assert_eq!(v.read_entry("docs/secret_report.txt").unwrap().as_slice(), secret_data.as_slice());

        // Rotate password without losing data
        v.change_password(b"NewEvenStronger#2027", Argon2Params::fast_for_tests(), "admin")
            .unwrap();
        drop(v);
        assert!(unlock_with_password(&dir, b"Strong!Passw0rd#2026", "old").is_err());
        let v_new = unlock_with_password(&dir, b"NewEvenStronger#2027", "admin").unwrap();
        assert_eq!(v_new.read_entry("docs/secret_report.txt").unwrap().as_slice(), secret_data.as_slice());
        drop(v_new);

        // Unlock via 24-word Recovery Key (forgot password path)
        let v_rec = unlock_with_recovery_phrase(
            &dir,
            init.recovery_bundle.mnemonic_24_words.as_str(),
            "recovery",
        )
        .unwrap();
        assert_eq!(v_rec.read_entry("docs/secret_report.txt").unwrap().as_slice(), secret_data.as_slice());
        drop(v_rec);

        // Unlock via Shamir 2-of-3 shares (shares 1 and 3)
        let shares = vec![
            init.recovery_bundle.shamir_2_of_3[0].clone(),
            init.recovery_bundle.shamir_2_of_3[2].clone(),
        ];
        let v_shamir = unlock_with_shamir_shares(&dir, &shares, "shamir-recovery").unwrap();
        assert_eq!(
            v_shamir.read_entry("docs/secret_report.txt").unwrap().as_slice(),
            secret_data.as_slice()
        );

        // Audit chain must verify cleanly
        let count = AuditLog::verify(&dir.join(AUDIT_FILE)).unwrap();
        assert!(count >= 5);

        // Tampering with audit log must be detected
        let log_path = dir.join(AUDIT_FILE);
        let original = fs::read_to_string(&log_path).unwrap();
        let modified = original.replacen("VAULT_UNLOCKED", "FAKE_EVENT", 1);
        fs::write(&log_path, modified).unwrap();
        assert!(AuditLog::verify(&log_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_rel_path_blocks_traversal_and_ads() {
        assert!(sanitize_rel_path("../secret.txt").is_err());
        assert!(sanitize_rel_path("/etc/passwd").is_err());
        assert!(sanitize_rel_path("C:\\Windows\\System32\\cmd.exe").is_err());
        assert!(sanitize_rel_path("file.txt:hidden_stream").is_err());
        assert_eq!(sanitize_rel_path("docs\\2026\\plan.pdf").unwrap(), "docs/2026/plan.pdf");
    }

    #[test]
    fn ingest_directory_and_empty_file_work_safely() {
        let vault_dir = temp_dir("ingest_vault");
        let src_dir = temp_dir("ingest_src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::write(src_dir.join("empty.txt"), b"").unwrap();
        fs::write(src_dir.join("sub/hello.txt"), b"hello vaultguard").unwrap();

        let _ = init_vault(
            &vault_dir,
            b"TestIngest!12345",
            Argon2Params::fast_for_tests(),
            "admin",
        )
        .unwrap();
        let mut v = unlock_with_password(&vault_dir, b"TestIngest!12345", "admin").unwrap();
        let n = v.ingest_directory(&src_dir, true, "admin").unwrap();
        assert_eq!(n, 2);
        assert!(!src_dir.join("empty.txt").exists());
        assert!(!src_dir.join("sub/hello.txt").exists());
        assert_eq!(v.read_entry("empty.txt").unwrap().as_slice(), b"");
        assert_eq!(v.read_entry("sub/hello.txt").unwrap().as_slice(), b"hello vaultguard");

        let _ = fs::remove_dir_all(&vault_dir);
        let _ = fs::remove_dir_all(&src_dir);
    }

    #[test]
    fn throttle_activates_after_repeated_failures() {
        let dir = temp_dir("throttle");
        let _ = init_vault(
            &dir,
            b"ThrottlePass#999",
            Argon2Params::fast_for_tests(),
            "admin",
        )
        .unwrap();
        for _ in 0..3 {
            assert!(unlock_with_password(&dir, b"WrongPass!123", "attacker").is_err());
        }
        // 4th attempt immediately must be throttled even with correct password
        let res = unlock_with_password(&dir, b"ThrottlePass#999", "admin");
        assert!(matches!(res, Err(VaultError::Throttled(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_multichunk_ingest_export_and_verify() {
        let vault_dir = temp_dir("stream_vault");
        let src_dir = temp_dir("stream_src");
        let export_path = temp_dir("stream_exp").join("large.bin");
        // 300 KiB spans 5x 64 KiB chunks, streaming with constant ~128 KiB RAM
        let payload: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(src_dir.join("large.bin"), &payload).unwrap();

        let _ = init_vault(
            &vault_dir,
            b"StreamPass!2026#",
            Argon2Params::fast_for_tests(),
            "admin",
        )
        .unwrap();
        let mut v = unlock_with_password(&vault_dir, b"StreamPass!2026#", "admin").unwrap();
        let count = v.ingest_directory(&src_dir, false, "admin").unwrap();
        assert_eq!(count, 1);
        assert_eq!(v.verify_all_blobs().unwrap(), 1);
        assert_eq!(
            v.export_entry_to_path("large.bin", &export_path, "admin").unwrap(),
            payload.len() as u64
        );
        assert_eq!(fs::read(&export_path).unwrap(), payload);
        assert!(v.read_entry_capped("large.bin", 64 * 1024).is_err());

        let _ = fs::remove_dir_all(&vault_dir);
        let _ = fs::remove_dir_all(&src_dir);
        if let Some(p) = export_path.parent() {
            let _ = fs::remove_dir_all(p);
        }
    }
}
