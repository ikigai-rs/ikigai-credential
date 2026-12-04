//! The cryptosuite as a parameter: what a Data Integrity `*-rdfc-*` suite contributes, the one
//! this crate implements ([`EddsaRdfc2022`]), and the set a host issues and verifies with
//! ([`Suites`]).
//!
//! Every suite here shares the rest of the proof: the `DataIntegrityProof` type, RDFC-1.0
//! canonicalization of the document and of the proof configuration (ikigai-rdf), and a
//! base58-btc multibase `proofValue` (ikigai-sign). A suite contributes its name, the key
//! algorithm ikigai-sign signs with, how its Multikey decodes, how the two canonical forms are
//! hashed into the message, and how a signature over that message is checked. That is the whole
//! of what the W3C drafts the quantum-resistant `*-rdfc-2024` suites in, so adopting one is a
//! new [`Cryptosuite`] beside this one, added to [`Suites`] and named in configuration. The
//! README's design note says when one is adopted.

use ed25519_dalek::{Signature, VerifyingKey};
use ikigai_sign::multikey::multikey_decode;
use std::fmt;
use std::sync::Arc;

/// One Data Integrity cryptosuite of the `*-rdfc-*` family.
pub trait Cryptosuite: Send + Sync {
    /// The proof's `cryptosuite` value, for example `eddsa-rdfc-2022`.
    fn name(&self) -> &str;

    /// The `sig:algorithm` ikigai-sign's `urn:sign:sign` answers for a key of this suite, for
    /// example `Ed25519`. The issue resource refuses a signature of any other algorithm.
    fn algorithm(&self) -> &str;

    /// Decode a public key given as a Multikey (`publicKeyMultibase`), refusing one of another
    /// type with a sentence fragment saying why. The bytes are this suite's own encoding of the
    /// key, which [`verify`](Self::verify) reads back.
    fn public_key(&self, multikey: &str) -> Result<Vec<u8>, String>;

    /// The message to sign: the hashes of the canonical proof configuration and the canonical
    /// document, combined as the suite says.
    fn hash(&self, canonical_proof_config: &str, canonical_document: &str) -> Vec<u8>;

    /// Required raw signature length, if the suite has a fixed length.
    fn signature_length(&self) -> Option<usize> {
        None
    }

    /// Check `signature` (raw, as decoded from `proofValue`) over `message` with `public_key`
    /// (as [`public_key`](Self::public_key) decoded it).
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String>;
}

/// `eddsa-rdfc-2022` ([Data Integrity EdDSA Cryptosuites v1.0](https://www.w3.org/TR/vc-di-eddsa/)):
/// SHA-256 of each canonical form, proof configuration first, signed with Ed25519. Keys are
/// Ed25519 Multikeys (`z6Mk…`), decoded by ikigai-sign.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EddsaRdfc2022;

impl EddsaRdfc2022 {
    /// Its `cryptosuite` value.
    ///
    /// ```
    /// use ikigai_credential::{Cryptosuite, EddsaRdfc2022};
    /// assert_eq!(EddsaRdfc2022.name(), EddsaRdfc2022::NAME);
    /// assert_eq!(EddsaRdfc2022::NAME, "eddsa-rdfc-2022");
    /// ```
    pub const NAME: &'static str = "eddsa-rdfc-2022";
}

impl Cryptosuite for EddsaRdfc2022 {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn algorithm(&self) -> &str {
        "Ed25519"
    }

    fn public_key(&self, multikey: &str) -> Result<Vec<u8>, String> {
        multikey_decode(multikey)
            .map(|key| key.as_bytes().to_vec())
            .map_err(|e| format!("it is not an Ed25519 Multikey: {e}"))
    }

    fn hash(&self, canonical_proof_config: &str, canonical_document: &str) -> Vec<u8> {
        crate::hash_data(canonical_proof_config, canonical_document).to_vec()
    }

    fn signature_length(&self) -> Option<usize> {
        Some(64)
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
        let key = <[u8; 32]>::try_from(public_key)
            .ok()
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .ok_or("the key is not an Ed25519 public key")?;
        let signature =
            Signature::from_slice(signature).map_err(|_| "the signature is not 64 bytes")?;
        key.verify_strict(message, &signature)
            .map_err(|_| "the signature does not verify".to_owned())
    }
}

/// The cryptosuites a host issues and verifies with, each under its name.
///
/// [`Suites::default`] holds [`EddsaRdfc2022`]; [`Suites::with`] adds another (or replaces the
/// one of the same name). Verification dispatches on the proof's `cryptosuite` through
/// [`Suites::get`], and a name not here is refused with [`Suites::listed`] in the sentence.
///
/// ```
/// use ikigai_credential::Suites;
/// let suites = Suites::default();
/// assert!(suites.get("eddsa-rdfc-2022").is_some());
/// assert!(suites.get("mldsa44-rdfc-2024").is_none());
/// assert_eq!(suites.listed(), "eddsa-rdfc-2022");
/// ```
#[derive(Clone)]
pub struct Suites(Vec<Arc<dyn Cryptosuite>>);

impl Suites {
    /// No cryptosuites: a verifier with these verifies nothing.
    pub fn none() -> Self {
        Suites(Vec::new())
    }

    /// These suites and `suite`, which replaces any suite of the same name.
    pub fn with(mut self, suite: impl Cryptosuite + 'static) -> Self {
        self.0.retain(|s| s.name() != suite.name());
        self.0.push(Arc::new(suite));
        self
    }

    /// The suite named `name`, if it is one of these.
    pub fn get(&self, name: &str) -> Option<&dyn Cryptosuite> {
        self.0.iter().find(|s| s.name() == name).map(|s| &**s)
    }

    /// The suites' names, in the order they were added.
    pub fn names(&self) -> Vec<&str> {
        self.0.iter().map(|s| s.name()).collect()
    }

    /// The names as a sentence reads them: `a`, `a and b`, `a, b and c`; `none` when empty.
    ///
    /// ```
    /// use ikigai_credential::{Cryptosuite, Suites};
    /// # struct Named(&'static str);
    /// # impl Cryptosuite for Named {
    /// #     fn name(&self) -> &str { self.0 }
    /// #     fn algorithm(&self) -> &str { "Ed25519" }
    /// #     fn public_key(&self, _: &str) -> Result<Vec<u8>, String> { Err("unused".into()) }
    /// #     fn hash(&self, _: &str, _: &str) -> Vec<u8> { Vec::new() }
    /// #     fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), String> { Err("unused".into()) }
    /// # }
    /// assert_eq!(Suites::none().listed(), "none");
    /// let two = Suites::default().with(Named("b-rdfc-2026"));
    /// assert_eq!(two.listed(), "eddsa-rdfc-2022 and b-rdfc-2026");
    /// assert_eq!(two.with(Named("c-rdfc-2026")).listed(), "eddsa-rdfc-2022, b-rdfc-2026 and c-rdfc-2026");
    /// ```
    pub fn listed(&self) -> String {
        match self.names().as_slice() {
            [] => "none".into(),
            [one] => (*one).into(),
            [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
        }
    }
}

impl Default for Suites {
    fn default() -> Self {
        Suites::none().with(EddsaRdfc2022)
    }
}

impl fmt::Debug for Suites {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Suites").field(&self.names()).finish()
    }
}
