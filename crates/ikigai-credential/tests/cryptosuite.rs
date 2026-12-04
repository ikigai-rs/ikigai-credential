//! The cryptosuite is a parameter: issuing takes the suite, and verifying dispatches on the
//! proof's `cryptosuite` through the verifier's `Suites`, refusing one it does not support with
//! a sentence naming it and the supported list. A test-only second suite
//! (`support/test_suite.rs`) exercises the path a post-quantum suite will take.

#[path = "support/test_suite.rs"]
mod test_suite;

use ed25519_dalek::{Signer as _, SigningKey};
use ikigai_credential::{
    issue, verify, Cryptosuite, EddsaRdfc2022, ProofOptions, Signer, Suites, Verdict,
};
use ikigai_sign::multikey::multikey_encode;
use serde_json::{json, Value};
use std::cell::RefCell;
use test_suite::{TestSuite, TEST_SUITE};

const NOW: &str = "2026-11-27T12:00:00Z";
const METHOD: &str = "did:web:iriref.org#key-1";

/// Signs in process, and remembers the length of the last message it was asked to sign.
struct Key(SigningKey, RefCell<usize>);

impl Signer for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        *self.1.borrow_mut() = message.len();
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
}

fn key() -> Key {
    Key(SigningKey::from_bytes(&[7u8; 32]), RefCell::new(0))
}

fn badge() -> Value {
    json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
        ],
        "id": "https://iriref.org/learn/student/id/s-7f3a/certificate/id/c-91d2",
        "type": ["VerifiableCredential", "OpenBadgeCredential"],
        "name": "Introduction to RDF",
        "issuer": {
            "id": "did:web:iriref.org",
            "type": ["Profile"],
            "name": "iriref.org",
            "url": "https://iriref.org/"
        },
        "validFrom": "2026-11-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "type": ["AchievementSubject"],
            "achievement": {
                "id": "urn:credential:achievement:course:rdf-intro:release:2026-1",
                "type": ["Achievement"],
                "name": "Introduction to RDF",
                "criteria": {
                    "id": "urn:credential:achievement:course:rdf-intro:release:2026-1:criteria",
                    "narrative": "Complete every unit's exercises and meet each unit's mastery rule."
                }
            }
        }
    })
}

fn options() -> ProofOptions {
    ProofOptions {
        created: "2026-11-27T00:00:00Z".into(),
        verification_method: METHOD.into(),
        proof_purpose: "assertionMethod".into(),
    }
}

fn issued(suite: &dyn Cryptosuite) -> Value {
    issue(&badge(), suite, &options(), &key()).unwrap()
}

fn check(secured: &Value, suites: &Suites) -> Verdict {
    let public = multikey_encode(&key().0.verifying_key());
    verify(secured.to_string().as_bytes(), NOW, suites, |method, _| {
        assert_eq!(method, METHOD);
        Ok(public.clone())
    })
    .unwrap()
}

fn both() -> Suites {
    Suites::default().with(TestSuite::new())
}

#[test]
fn the_suite_issued_with_is_the_one_the_proof_names_and_hashes_with() {
    let signer = key();
    let secured = issue(&badge(), &EddsaRdfc2022, &options(), &signer).unwrap();
    assert_eq!(secured["proof"]["cryptosuite"], "eddsa-rdfc-2022");
    assert_eq!(*signer.1.borrow(), 64, "SHA-256 twice");

    let signer = key();
    let secured = issue(&badge(), &TestSuite::new(), &options(), &signer).unwrap();
    assert_eq!(secured["proof"]["cryptosuite"], TEST_SUITE);
    assert_eq!(*signer.1.borrow(), 128, "the test suite's SHA-512 twice");
}

#[test]
fn verification_dispatches_on_the_proofs_cryptosuite() {
    let suites = both();
    let eddsa = check(&issued(&EddsaRdfc2022), &suites);
    assert_eq!(eddsa, Verdict::Valid(EddsaRdfc2022::NAME.into()));
    assert_eq!(
        eddsa.sentence(),
        "The credential is valid: its eddsa-rdfc-2022 proof matches the issuer's key, and it is \
         within its validity period."
    );
    let test = check(&issued(&TestSuite::new()), &suites);
    assert_eq!(test, Verdict::Valid(TEST_SUITE.into()));
    assert_eq!(
        test.sentence(),
        "The credential is valid: its test-rdfc-2026 proof matches the issuer's key, and it is \
         within its validity period."
    );
}

#[test]
fn a_proof_relabeled_with_another_supported_suite_does_not_verify() {
    // Relabeling changes the signed proof configuration, so the signature must fail.
    // The preceding test proves dispatch by successfully verifying proofs of both suites.
    let suites = both();
    for (from, to) in [
        (issued(&EddsaRdfc2022), TEST_SUITE),
        (issued(&TestSuite::new()), EddsaRdfc2022::NAME),
    ] {
        let mut relabeled = from;
        relabeled["proof"]["cryptosuite"] = to.into();
        assert_eq!(
            check(&relabeled, &suites).sentence(),
            "The credential is not valid: its proof does not match the issuer's key, so it was \
             changed after signing or signed by another key."
        );
    }
}

#[test]
fn an_unknown_cryptosuite_is_refused_naming_it_and_the_supported_list() {
    assert_eq!(
        check(&issued(&TestSuite::new()), &Suites::default()).sentence(),
        "The credential is not valid: its proof's cryptosuite \"test-rdfc-2026\" is not one this \
         verifier supports; it supports eddsa-rdfc-2022."
    );
    let mut secured = issued(&EddsaRdfc2022);
    secured["proof"]["cryptosuite"] = "mldsa44-rdfc-2024".into();
    assert_eq!(
        check(&secured, &both()).sentence(),
        "The credential is not valid: its proof's cryptosuite \"mldsa44-rdfc-2024\" is not one \
         this verifier supports; it supports eddsa-rdfc-2022 and test-rdfc-2026."
    );
    assert_eq!(
        check(&secured, &Suites::none()).sentence(),
        "The credential is not valid: its proof's cryptosuite \"mldsa44-rdfc-2024\" is not one \
         this verifier supports; it supports none."
    );
}

#[test]
fn a_proof_with_no_cryptosuite_is_refused_naming_the_supported_list() {
    let mut secured = issued(&EddsaRdfc2022);
    secured["proof"]
        .as_object_mut()
        .unwrap()
        .remove("cryptosuite");
    assert_eq!(
        check(&secured, &Suites::default()).sentence(),
        "The credential is not valid: its proof names no cryptosuite; this verifier supports \
         eddsa-rdfc-2022."
    );
    secured["proof"]["cryptosuite"] = json!(["eddsa-rdfc-2022"]);
    assert_eq!(
        check(&secured, &Suites::default()).sentence(),
        "The credential is not valid: its proof names no cryptosuite; this verifier supports \
         eddsa-rdfc-2022."
    );
}

#[test]
fn an_unknown_cryptosuite_is_repeated_escaped_and_cut() {
    // The name comes from the request: data, repeated only quoted, with control characters
    // escaped, and no longer than 64 characters.
    let mut secured = issued(&EddsaRdfc2022);
    secured["proof"]["cryptosuite"] = format!("evil\u{1b}[2J{}", "x".repeat(100)).into();
    let sentence = check(&secured, &Suites::default()).sentence();
    assert!(!sentence.chars().any(char::is_control), "{sentence:?}");
    assert!(
        sentence.starts_with(
            "The credential is not valid: its proof's cryptosuite \"evil\\u{1b}[2Jxxx"
        ),
        "{sentence}"
    );
    assert!(
        sentence.contains("x\" (cut at 64 characters) is not one this verifier supports"),
        "{sentence}"
    );
}

#[test]
fn a_key_the_suite_cannot_read_is_refused_naming_the_suite() {
    let secured = issued(&EddsaRdfc2022);
    let verdict = verify(
        secured.to_string().as_bytes(),
        NOW,
        &Suites::default(),
        |_, _| Ok("zNotAMultikey".into()),
    )
    .unwrap();
    let sentence = verdict.sentence();
    assert!(
        sentence.starts_with(
            "The credential is not valid: its issuer's key did:web:iriref.org#key-1 is not a key \
             for eddsa-rdfc-2022: it is not an Ed25519 Multikey"
        ),
        "{sentence}"
    );
    assert!(sentence.ends_with('.'), "{sentence}");
}
