//! A test-only second cryptosuite, so the dispatch on `cryptosuite` is exercised by a suite
//! other than `eddsa-rdfc-2022`, the way a post-quantum suite will be. It is NOT a standard and
//! nothing outside these tests accepts it.
//!
//! It shares Ed25519 keys with `eddsa-rdfc-2022` (ikigai-sign signs only Ed25519 and ES256),
//! but hashes each canonical form with SHA-512, so its message is 128 bytes, not 64: a proof
//! checked with the wrong suite does not verify. The algorithm it asks ikigai-sign for is a
//! field, so a test can configure a suite whose key type the signer does not hold.

use ed25519_dalek::{Signature, VerifyingKey};
use ikigai_credential::Cryptosuite;
use ikigai_sign::multikey::multikey_decode;
use sha2::{Digest, Sha512};

/// The test suite's `cryptosuite` value.
pub const TEST_SUITE: &str = "test-rdfc-2026";

pub struct TestSuite {
    pub name: &'static str,
    pub algorithm: &'static str,
}

impl TestSuite {
    /// The suite as the tests configure it: Ed25519 keys, SHA-512 hashing.
    pub const fn new() -> Self {
        TestSuite {
            name: TEST_SUITE,
            algorithm: "Ed25519",
        }
    }
}

impl Cryptosuite for TestSuite {
    fn name(&self) -> &str {
        self.name
    }

    fn algorithm(&self) -> &str {
        self.algorithm
    }

    fn public_key(&self, multikey: &str) -> Result<Vec<u8>, String> {
        multikey_decode(multikey)
            .map(|key| key.as_bytes().to_vec())
            .map_err(|e| format!("it is not an Ed25519 Multikey: {e}"))
    }

    fn hash(&self, canonical_proof_config: &str, canonical_document: &str) -> Vec<u8> {
        let mut out = Sha512::digest(canonical_proof_config.as_bytes()).to_vec();
        out.extend_from_slice(&Sha512::digest(canonical_document.as_bytes()));
        out
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
        let key = <[u8; 32]>::try_from(public_key)
            .ok()
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .ok_or("the key is not an Ed25519 public key")?;
        let signature = Signature::from_slice(signature).map_err(|e| e.to_string())?;
        key.verify_strict(message, &signature)
            .map_err(|e| e.to_string())
    }
}
