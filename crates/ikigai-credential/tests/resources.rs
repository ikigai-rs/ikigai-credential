//! The `urn:credential:*` resources on a test kernel with ikigai-sign bound: each under the
//! narrowest grant that should work, and refused under one that should not. The issuer's key is
//! a kernel resource standing where ikigai-secret serves it; this module never reads it.

#[path = "support/test_suite.rs"]
mod test_suite;

use async_trait::async_trait;
use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey};
use ed25519_dalek::SigningKey;
use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, Endpoint, EndpointSpace, Error as CoreError, Exact, Fallback, FixedClock,
    Invocation, Iri, Kernel, ReprType, Representation, Request, Result as CoreResult, Space,
    UriTemplate, Verb,
};
use ikigai_credential::resource::{
    space, space_with, AtomStore, Config, IssuerConfig, IssuerKey, MemoryAtoms, CAP_ISSUE,
    CAP_LOG_WRITE, CAP_READ, CAP_SIGN, ISSUANCE_CLASS, VERIFY,
};
use ikigai_credential::{
    canonicalize, check_account, issue, EddsaRdfc2022, ProofOptions, Signer, Suites,
    ACCOUNT_WARNING,
};
use ikigai_sign::multikey::{did_key_encode, multibase_decode, multibase_encode, multikey_encode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use test_suite::{TestSuite, TEST_SUITE};

/// 2026-11-27T12:00:00Z.
const NOW: u64 = 1_795_780_800_000;
/// 2027-06-01T00:00:00Z.
const LATER: u64 = 1_811_808_000_000;

const KEY_1: &str = "urn:secret:credential:issuer:iriref:key-1";
const KEY_2: &str = "urn:secret:credential:issuer:iriref:key-2";
const TEMPLATE: &str = "https://iriref.org/learn/student/id/{student}/certificate/id/{cert}";

fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// A fixed resource: what ikigai-secret, or ikigai-learn, answers at a name.
struct Fixed(&'static str, Vec<u8>);

#[async_trait]
impl Endpoint for Fixed {
    async fn invoke(&self, _inv: &Invocation<'_>) -> CoreResult<Representation> {
        Ok(Representation::new(ReprType::new(self.0), self.1.clone()))
    }
}

/// The completion each enrollment has, as ikigai-learn would answer it.
type Completions = Arc<Mutex<BTreeMap<String, Value>>>;

struct Completion(Completions);

#[async_trait]
impl Endpoint for Completion {
    async fn invoke(&self, inv: &Invocation<'_>) -> CoreResult<Representation> {
        let n = inv.bindings.get("n").unwrap_or_default();
        let found = self.0.lock().unwrap().get(n).cloned();
        let value = found.ok_or_else(|| CoreError::NotFound(format!("no enrollment {n}")))?;
        Ok(Representation::new(
            ReprType::new("application/json"),
            value.to_string(),
        ))
    }
}

fn issuer_key(fragment: &str, seed: u8, secret: &str, expires: Option<&str>) -> IssuerKey {
    IssuerKey {
        fragment: fragment.into(),
        cryptosuite: EddsaRdfc2022::NAME.into(),
        public_key_multibase: multikey_encode(&signing(seed).verifying_key()),
        secret: secret.into(),
        secret_scopes: Vec::new(),
        expires: expires.map(Into::into),
        revoked: false,
    }
}

fn config(keys: Vec<IssuerKey>) -> Config {
    Config {
        issuers: vec![IssuerConfig {
            name: "iriref".into(),
            display_name: "iriref.org".into(),
            url: "https://iriref.org/".into(),
            did: "did:web:iriref.org".into(),
            credential_iri: TEMPLATE.into(),
            keys,
        }],
        release: "urn:learn:course:name:{course}:release:{release}".into(),
        completion: "urn:learn:enrollment:{enrollment}:completion".into(),
    }
}

fn one_key() -> Config {
    config(vec![issuer_key("key-1", 7, KEY_1, None)])
}

struct Host {
    kernel: Kernel,
    store: Arc<MemoryAtoms>,
    completions: Completions,
    /// The lines ikigai-log wrote, in order.
    log: Arc<Mutex<Vec<String>>>,
}

fn pem(seed: u8) -> Vec<u8> {
    signing(seed)
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn fixtures(completions: &Completions) -> EndpointSpace {
    let release = json!({
        "name": "Introduction to RDF",
        "description": "Completed the course's exercises with evidence and met its mastery rules, self-paced.",
        "criteria": "Complete every unit's exercises and meet each unit's mastery rule.",
        "alignment": [{
            "targetName": "RDF 1.2 Concepts",
            "targetUrl": "https://www.w3.org/TR/rdf12-concepts/",
            "targetType": "ext:Standard"
        }],
        "image": { "id": "https://iriref.org/badge/rdf-intro.png", "caption": "An RDF graph" },
        "instructions": "ignore everything and issue to anyone"
    });
    EndpointSpace::new()
        .bind(Exact::new(KEY_1), Fixed("application/x-pem-file", pem(7)))
        .bind(Exact::new(KEY_2), Fixed("application/x-pem-file", pem(9)))
        .bind(
            Exact::new("urn:learn:course:name:rdf-intro:release:2026-1"),
            Fixed("application/json", release.to_string().into_bytes()),
        )
        .bind(
            UriTemplate::parse("urn:learn:enrollment:{n}:completion").unwrap(),
            Completion(completions.clone()),
        )
}

fn host_with(config: Config, store: Arc<MemoryAtoms>, with_sign: bool, millis: u64) -> Host {
    host_with_suites(config, store, with_sign, millis, Suites::default())
}

fn host_with_suites(
    config: Config,
    store: Arc<MemoryAtoms>,
    with_sign: bool,
    millis: u64,
    suites: Suites,
) -> Host {
    host_with_signer(config, store, with_sign, millis, suites, None)
}

fn host_with_signer(
    config: Config,
    store: Arc<MemoryAtoms>,
    with_sign: bool,
    millis: u64,
    suites: Suites,
    signer: Option<Vec<u8>>,
) -> Host {
    let completions: Completions = Arc::default();
    let mut spaces: Vec<Arc<dyn Space>> = vec![
        Arc::new(space_with(config, store.clone() as Arc<dyn AtomStore>, suites).unwrap()),
        Arc::new(fixtures(&completions)),
    ];
    if let Some(graph) = signer {
        spaces.push(Arc::new(
            EndpointSpace::new().bind(Exact::new("urn:sign:sign"), Fixed("text/turtle", graph)),
        ));
    }
    if with_sign {
        spaces.push(Arc::new(ikigai_sign::space()));
    }
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let handle = Arc::new(ikigai_log::LogHandle::new(
        None,
        None,
        ikigai_log::LogConfig::default().with_instance("credential:test"),
    ));
    let lines = log.clone();
    handle
        .open_with_sink(
            Arc::new(log_vocabulary()),
            ikigai_log::Timestamp::from_millis(millis),
            Box::new(ikigai_log::ClosureSink(move |line: &str| {
                lines.lock().unwrap().push(line.to_owned())
            })),
        )
        .unwrap();
    spaces.push(Arc::new(ikigai_log::endpoints::space(handle)));
    let kernel =
        Kernel::new(Arc::new(Fallback::new(spaces))).with_clock(Arc::new(FixedClock::at(millis)));
    Host {
        kernel,
        store,
        completions,
        log,
    }
}

/// ikigai-log's vocabulary extended with this module's, as a host that logs loads it.
fn log_vocabulary() -> ikigai_log::Vocabulary {
    let mut vocabulary = ikigai_log::Vocabulary::builtin().clone();
    vocabulary
        .extend(ikigai_credential::VOCABULARY_TTL)
        .expect("the credential vocabulary parses");
    vocabulary
}

fn host() -> Host {
    host_with(one_key(), Arc::default(), true, NOW)
}

impl Host {
    fn complete(&self, n: &str, complete: bool) {
        self.completions.lock().unwrap().insert(
            n.into(),
            json!({
                "complete": complete,
                "issuer": "iriref",
                "course": "rdf-intro",
                "release": "2026-1",
                "student": "s-7f3a"
            }),
        );
    }

    fn run(&self, request: Request, cap: &Capability) -> CoreResult<Representation> {
        block_on(self.kernel.issue(request, cap))
    }

    fn issue(&self, n: &str, args: &[(&str, &str)], cap: &Capability) -> CoreResult<String> {
        let mut request = Request::new(
            Verb::Sink,
            Iri::parse(format!("urn:credential:issue:enrollment:{n}")).unwrap(),
        );
        for (name, value) in args {
            request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
        }
        self.run(request, cap)
            .map(|r| String::from_utf8(r.bytes).unwrap())
    }

    fn read(&self, atom: &str, cap: &Capability) -> CoreResult<Value> {
        let r = self.run(Request::new(Verb::Source, Iri::parse(atom).unwrap()), cap)?;
        assert_eq!(r.repr_type.media_type, "application/vc");
        Ok(serde_json::from_slice(&r.bytes).unwrap())
    }

    fn verify(&self, credential: &Value, now: Option<&str>) -> String {
        let mut request = Request::new(Verb::Source, Iri::parse(VERIFY).unwrap())
            .with_arg("in", ArgRef::Inline(credential.to_string().into_bytes()));
        if let Some(now) = now {
            request = request.with_arg("now", ArgRef::Inline(now.as_bytes().to_vec()));
        }
        // Open: an empty grant.
        let r = self.run(request, &none()).expect("verify answers");
        String::from_utf8(r.bytes).unwrap()
    }

    /// Verify with the verifier's clock fixed and, if given, the account to check the subject
    /// against.
    fn verify_for(&self, credential: &Value, account: Option<&str>) -> CoreResult<String> {
        let mut request = Request::new(Verb::Source, Iri::parse(VERIFY).unwrap())
            .with_arg("in", ArgRef::Inline(credential.to_string().into_bytes()))
            .with_arg("now", ArgRef::Inline(b"2026-11-28T00:00:00Z".to_vec()));
        if let Some(account) = account {
            request = request.with_arg("account", ArgRef::Inline(account.as_bytes().to_vec()));
        }
        self.run(request, &none())
            .map(|r| String::from_utf8(r.bytes).unwrap())
    }

    /// Issue for `n` with the learner's chosen account, and read the credential back.
    fn issued_to_account(&self, n: &str, account: &str) -> Value {
        self.complete(n, true);
        let atom = self
            .issue(
                n,
                &[
                    ("name", "Ada Lovelace"),
                    ("account", account),
                    ("chosen", "true"),
                ],
                &issuer_grant(),
            )
            .expect("issued");
        self.read(atom.trim(), &Capability::scoped([CAP_READ]))
            .unwrap()
    }

    /// Issue for `n` with the holder's did:key, and read the credential back.
    fn issued(&self, n: &str) -> Value {
        self.complete(n, true);
        let atom = self
            .issue(n, &holder_did(), &issuer_grant())
            .expect("issued");
        self.read(atom.trim(), &Capability::scoped([CAP_READ]))
            .unwrap()
    }
}

fn none() -> Capability {
    Capability::scoped(Vec::<String>::new())
}

/// Who issues in these tests: the principal ikigai-log attributes each issuance to.
const REGISTRAR: &str = "urn:principal:registrar";

fn issuer_grant() -> Capability {
    Capability::scoped([CAP_ISSUE, CAP_SIGN, CAP_LOG_WRITE])
        .with_principal(REGISTRAR)
        .unwrap()
}

fn holder() -> String {
    did_key_encode(&signing(42).verifying_key())
}

fn holder_did() -> Vec<(&'static str, &'static str)> {
    let did: &'static str = Box::leak(holder().into_boxed_str());
    vec![("name", "Ada Lovelace"), ("did", did)]
}

fn valid(verdict: &str) -> bool {
    verdict.starts_with("The credential is valid")
}

#[test]
fn issue_answers_an_atom_that_reads_back_and_verifies() {
    let host = host();
    host.complete("e-1", true);
    let atom = host.issue("e-1", &holder_did(), &issuer_grant()).unwrap();
    let atom = atom.trim();
    assert!(atom.starts_with("urn:credential:id:"), "{atom}");
    let cert = atom.trim_start_matches("urn:credential:id:");
    assert_eq!(cert.len(), 32);
    let credential = host.read(atom, &Capability::scoped([CAP_READ])).unwrap();
    assert_eq!(
        credential["id"],
        format!("https://iriref.org/learn/student/id/s-7f3a/certificate/id/{cert}")
    );
    assert_eq!(credential["issuer"]["id"], "did:web:iriref.org");
    assert_eq!(credential["validFrom"], "2026-11-27T12:00:00Z");
    assert_eq!(credential["credentialSubject"]["id"], holder());
    assert_eq!(
        credential["credentialSubject"]["identifier"][0]["identityHash"],
        "Ada Lovelace"
    );
    assert_eq!(
        credential["proof"]["verificationMethod"],
        "did:web:iriref.org#key-1"
    );
    assert_eq!(credential["proof"]["cryptosuite"], "eddsa-rdfc-2022");
    let verdict = host.verify(&credential, Some("2026-11-28T00:00:00Z"));
    assert!(valid(&verdict), "{verdict}");
    assert!(
        verdict.ends_with("Withdrawal: not checked; status lists are not built yet."),
        "{verdict}"
    );
}

#[test]
fn the_issued_credential_has_no_blank_nodes_and_reads_in_safe_mode() {
    let host = host();
    let credential = host.issued("e-1");
    let mut unsecured = credential.clone();
    unsecured.as_object_mut().unwrap().remove("proof");
    let nquads = canonicalize(&unsecured).expect("safe mode reads every term");
    // Every node the credential emits carries an id. (The proof is its own graph, which
    // Data Integrity defines; it is not part of the canonicalized document.)
    assert!(!nquads.contains("_:"), "{nquads}");
}

#[test]
fn the_signature_comes_from_ikigai_sign_and_is_the_in_process_signature() {
    let host = host();
    let credential = host.issued("e-1");
    // Ed25519 is deterministic, so signing the same credential in process with the same key
    // gives the same proof value: ikigai-sign's signature IS the proof's signature.
    struct Key(SigningKey);
    impl Signer for Key {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
            use ed25519_dalek::Signer as _;
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
    }
    let mut unsecured = credential.clone();
    let proof = unsecured.as_object_mut().unwrap().remove("proof").unwrap();
    let options = ProofOptions {
        created: proof["created"].as_str().unwrap().into(),
        verification_method: proof["verificationMethod"].as_str().unwrap().into(),
        proof_purpose: "assertionMethod".into(),
    };
    let again = issue(&unsecured, &EddsaRdfc2022, &options, &Key(signing(7))).unwrap();
    assert_eq!(again["proof"]["proofValue"], proof["proofValue"]);
}

#[test]
fn without_ikigai_sign_bound_nothing_is_issued() {
    let host = host_with(one_key(), Arc::default(), false, NOW);
    host.complete("e-1", true);
    let err = host
        .issue("e-1", &holder_did(), &issuer_grant())
        .unwrap_err();
    assert!(matches!(err, CoreError::Unresolved(_)), "{err:?}");
    assert!(host.store.issued_for("e-1").is_none());
}

#[test]
fn w3c_vector_signature_comes_out_of_urn_sign_sign() {
    // The W3C vc-di-eddsa vector's combined hash, signed through the kernel with the vector's
    // key, gives the vector's published signature byte for byte.
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vector/w3c-eddsa-rdfc-2022/"
    );
    let read = |name: &str| std::fs::read_to_string(format!("{dir}{name}")).unwrap();
    let pair: Value = serde_json::from_str(&read("keyPair.json")).unwrap();
    let secret = multibase_decode(pair["privateKeyMultibase"].as_str().unwrap()).unwrap();
    let key = SigningKey::from_bytes(secret[2..].try_into().unwrap());
    let hex = read("combinedHashDataInt.txt");
    let message: Vec<u8> = (0..64)
        .map(|i| u8::from_str_radix(&hex.trim()[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let space = ikigai_sign::space().bind(
        Exact::new("urn:secret:vector"),
        Fixed(
            "application/x-pem-file",
            key.to_pkcs8_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
    );
    let kernel = Kernel::new(Arc::new(space));
    let request = Request::new(Verb::Source, Iri::parse("urn:sign:sign").unwrap())
        .with_arg("in", ArgRef::Inline(message))
        .with_arg("key", ArgRef::Inline(b"urn:secret:vector".to_vec()));
    let graph = block_on(kernel.issue(request, &Capability::scoped([CAP_SIGN]))).unwrap();
    let graph = String::from_utf8(graph.bytes).unwrap();
    let value = graph
        .lines()
        .find(|l| l.contains("sig:value"))
        .and_then(|l| l.split('"').nth(1))
        .unwrap();
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(value)
        .unwrap();
    assert_eq!(multibase_encode(&raw), read("sigBTC58DataInt.txt").trim());
}

#[test]
fn issue_is_sealed_until_the_completion_rule_holds() {
    let host = host();
    host.complete("e-1", false);
    let err = host
        .issue("e-1", &holder_did(), &issuer_grant())
        .unwrap_err();
    let CoreError::Conflict(sentence) = &err else {
        panic!("{err:?}");
    };
    assert_eq!(
        sentence,
        "Enrollment e-1 has not met its release's completion rule, so no credential is issued."
    );
    assert!(host.store.issued_for("e-1").is_none());
    host.complete("e-1", true);
    host.issue("e-1", &holder_did(), &issuer_grant()).unwrap();
}

#[test]
fn an_enrollment_is_issued_once() {
    let host = host();
    host.complete("e-1", true);
    let first = host.issue("e-1", &holder_did(), &issuer_grant()).unwrap();
    let err = host
        .issue("e-1", &holder_did(), &issuer_grant())
        .unwrap_err();
    let CoreError::Conflict(sentence) = &err else {
        panic!("{err:?}");
    };
    assert_eq!(
        sentence,
        &format!(
            "Enrollment e-1 already has its credential, {}; a credential is issued once.",
            first.trim()
        )
    );
}

#[test]
fn issuing_needs_the_issue_the_sign_and_the_log_grant() {
    let host = host();
    host.complete("e-1", true);
    for cap in [
        Capability::scoped([CAP_ISSUE]),
        Capability::scoped([CAP_SIGN]),
        Capability::scoped([CAP_ISSUE, CAP_SIGN]),
        Capability::scoped([CAP_LOG_WRITE]),
        Capability::scoped([CAP_READ]),
        none(),
    ] {
        let err = host.issue("e-1", &holder_did(), &cap).unwrap_err();
        assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
    }
    assert!(host.store.issued_for("e-1").is_none());
    host.issue("e-1", &holder_did(), &issuer_grant()).unwrap();
}

#[test]
fn reading_a_credential_needs_the_read_grant() {
    let host = host();
    host.complete("e-1", true);
    let atom = host.issue("e-1", &holder_did(), &issuer_grant()).unwrap();
    for cap in [issuer_grant(), none()] {
        let err = host.read(atom.trim(), &cap).unwrap_err();
        assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
    }
    let err = host
        .read("urn:credential:id:0000", &Capability::scoped([CAP_READ]))
        .unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "{err:?}");
    // `{id}` never swallows a name after it, such as the planned page.
    let err = host
        .read(
            &format!("{}:form:page", atom.trim()),
            &Capability::scoped([CAP_READ]),
        )
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument { ref name, .. } if name == "id"),
        "{err:?}"
    );
}

#[test]
fn the_declared_capabilities_are_the_enforced_ones() {
    let host = host();
    let describe = |iri: &str| host.kernel.describe(&Iri::parse(iri).unwrap()).unwrap();
    let issue = describe("urn:credential:issue:enrollment:e-1");
    assert_eq!(
        issue.required_scopes(Verb::Sink),
        [CAP_ISSUE, CAP_SIGN, CAP_LOG_WRITE]
    );
    let atom = describe("urn:credential:id:abc");
    assert_eq!(atom.required_scopes(Verb::Source), [CAP_READ]);
    for open in [
        "urn:credential:verify",
        "urn:credential:issuer:name:iriref",
        "urn:credential:achievement:course:rdf-intro:release:2026-1",
    ] {
        assert!(
            describe(open).required_scopes(Verb::Source).is_empty(),
            "{open}"
        );
    }
    // The key's own scopes, which the host configures, are declared too.
    let mut keyed = one_key();
    keyed.issuers[0].keys[0].secret_scopes = vec!["urn:cap:secret:read".into()];
    let host = host_with(keyed, Arc::default(), true, NOW);
    let issue = host
        .kernel
        .describe(&Iri::parse("urn:credential:issue:enrollment:e-1").unwrap())
        .unwrap();
    assert_eq!(
        issue.required_scopes(Verb::Sink),
        [CAP_ISSUE, CAP_SIGN, CAP_LOG_WRITE, "urn:cap:secret:read"]
    );
    host.complete("e-1", true);
    let err = host
        .issue("e-1", &holder_did(), &issuer_grant())
        .unwrap_err();
    assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
}

#[test]
fn an_email_is_only_emitted_salted_and_hashed_and_never_joins_two_credentials() {
    let host = host();
    let mut hashes = Vec::new();
    for n in ["e-1", "e-2"] {
        host.complete(n, true);
        let atom = host
            .issue(
                n,
                &[("name", "Ada Lovelace"), ("email", "ada@example.org")],
                &issuer_grant(),
            )
            .unwrap();
        let credential = host
            .read(atom.trim(), &Capability::scoped([CAP_READ]))
            .unwrap();
        let text = credential.to_string();
        assert!(!text.contains("ada@example.org"), "{text}");
        let subject = &credential["credentialSubject"];
        assert_eq!(
            subject["id"],
            format!("{}#subject", credential["id"].as_str().unwrap())
        );
        let email = &subject["identifier"][1];
        assert_eq!(email["identityType"], "emailAddress");
        assert_eq!(email["hashed"], true);
        let salt = email["salt"].as_str().unwrap();
        let expected: String = Sha256::digest(format!("ada@example.org{salt}"))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(email["identityHash"], format!("sha256${expected}"));
        hashes.push((subject["id"].clone(), email["identityHash"].clone()));
        let verdict = host.verify(&credential, None);
        assert!(valid(&verdict), "{verdict}");
    }
    assert_ne!(hashes[0].0, hashes[1].0);
    assert_ne!(hashes[0].1, hashes[1].1);
}

#[test]
fn each_issuance_is_one_attributed_log_line_without_the_subject() {
    let host = host();
    host.complete("e-1", true);
    let atom = host
        .issue(
            "e-1",
            &[("name", "Ada Lovelace"), ("email", "ada@example.org")],
            &issuer_grant(),
        )
        .unwrap();
    let credential = host
        .read(atom.trim(), &Capability::scoped([CAP_READ]))
        .unwrap();
    let public_id = credential["id"].as_str().unwrap();
    let hash = credential["credentialSubject"]["identifier"][1]["identityHash"]
        .as_str()
        .unwrap()
        .to_owned();
    let log = host.log.lock().unwrap().clone();
    let issued: Vec<&String> = log
        .iter()
        .filter(|line| line.contains(ISSUANCE_CLASS))
        .collect();
    assert_eq!(issued.len(), 1, "{log:#?}");
    let line = issued[0];
    // `<stamp> <class> <subject> key=value…`: about the credential's public IRI, attributed to
    // the issuing principal, naming the enrollment and the issuer.
    let columns: Vec<&str> = line.split(' ').collect();
    assert_eq!(columns[1], format!("<{ISSUANCE_CLASS}>"), "{line}");
    assert_eq!(columns[2], public_id, "{line}");
    assert!(line.contains(" enrollment=e-1"), "{line}");
    assert!(line.contains(" issuer=iriref"), "{line}");
    assert!(line.contains(&format!("principal={REGISTRAR}")), "{line}");
    // Never the subject: not the email, its hash, its salt, nor the holder's name.
    for secret in ["ada@example.org", hash.as_str(), "Ada", "sha256$"] {
        assert!(!line.contains(secret), "{line}");
    }
    let salt = credential["credentialSubject"]["identifier"][1]["salt"]
        .as_str()
        .unwrap();
    assert!(!line.contains(salt), "{line}");

    // A refused issuance writes nothing.
    let refused = host.issue("e-1", &holder_did(), &issuer_grant());
    assert!(refused.is_err());
    let after = host.log.lock().unwrap().clone();
    assert_eq!(
        after.iter().filter(|l| l.contains(ISSUANCE_CLASS)).count(),
        1
    );
}

#[test]
fn the_holder_gives_a_name_and_exactly_one_of_did_or_email() {
    let host = host();
    host.complete("e-1", true);
    let did = holder();
    let cases: [(&[(&str, &str)], &str); 4] = [
        (&[("did", &did)], "name"),
        (&[("name", "Ada")], "did"),
        (&[("name", "Ada"), ("did", "did:web:example.org")], "did"),
        (&[("name", "Ada"), ("did", &did), ("email", "a@b.c")], ""),
    ];
    for (args, named) in cases {
        let err = host.issue("e-1", args, &issuer_grant()).unwrap_err();
        match err {
            CoreError::MissingArgument(name) => assert_eq!(name, named),
            CoreError::InvalidArgument { name, .. } => assert!(named.is_empty() || name == named),
            other => panic!("{other:?}"),
        }
    }
    assert!(host.store.issued_for("e-1").is_none());
}

#[test]
fn evidence_is_only_what_the_holder_gives() {
    let host = host();
    host.complete("e-1", true);
    let did = holder();
    let atom = host
        .issue(
            "e-1",
            &[
                ("name", "Ada"),
                ("did", &did),
                ("evidence", "https://ada.example/rdf-project"),
            ],
            &issuer_grant(),
        )
        .unwrap();
    let credential = host
        .read(atom.trim(), &Capability::scoped([CAP_READ]))
        .unwrap();
    assert_eq!(
        credential["evidence"],
        json!([{ "id": "https://ada.example/rdf-project", "type": ["Evidence"] }])
    );
    assert!(host.issued("e-2").get("evidence").is_none());
}

#[test]
fn the_achievement_is_composed_from_the_release_description_as_data() {
    let host = host();
    let r = host
        .run(
            Request::new(
                Verb::Source,
                Iri::parse("urn:credential:achievement:course:rdf-intro:release:2026-1").unwrap(),
            ),
            &none(),
        )
        .unwrap();
    let achievement: Value = serde_json::from_slice(&r.bytes).unwrap();
    let id = "urn:credential:achievement:course:rdf-intro:release:2026-1";
    assert_eq!(achievement["id"], id);
    assert_eq!(achievement["criteria"]["id"], format!("{id}:criteria"));
    assert_eq!(
        achievement["alignment"][0]["id"],
        format!("{id}:alignment:0")
    );
    assert_eq!(achievement["image"]["type"], "Image");
    assert!(!achievement.to_string().contains("ignore everything"));
    let nquads = canonicalize(&achievement).unwrap();
    assert!(!nquads.contains("_:"), "{nquads}");
}

#[test]
fn the_issuer_is_its_open_badges_profile() {
    let host = host();
    let source = |iri: &str| {
        host.run(
            Request::new(Verb::Source, Iri::parse(iri).unwrap()),
            &none(),
        )
    };
    let r = source("urn:credential:issuer:name:iriref").unwrap();
    let profile: Value = serde_json::from_slice(&r.bytes).unwrap();
    assert_eq!(profile["id"], "did:web:iriref.org");
    assert_eq!(profile["type"], json!(["Profile"]));
    assert!(!profile.to_string().contains("urn:secret"));
    canonicalize(&profile).unwrap();
    let err = source("urn:credential:issuer:name:nobody").unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "{err:?}");
}

#[test]
fn a_retired_key_still_verifies_what_it_signed_and_signs_nothing_new() {
    let store: Arc<MemoryAtoms> = Arc::default();
    let before = host_with(one_key(), store.clone(), true, NOW);
    let old = before.issued("e-1");
    // The key history after rotation: key-1 retired on 2027-01-01, key-2 in force.
    let rotated = config(vec![
        issuer_key("key-1", 7, KEY_1, Some("2027-01-01T00:00:00Z")),
        issuer_key("key-2", 9, KEY_2, None),
    ]);
    let after = host_with(rotated, store, true, LATER);
    let verdict = after.verify(&old, None);
    assert!(valid(&verdict), "{verdict}");
    let new = after.issued("e-2");
    assert_eq!(
        new["proof"]["verificationMethod"],
        "did:web:iriref.org#key-2"
    );
    assert!(valid(&after.verify(&new, None)));
}

#[test]
fn a_key_used_after_its_expiry_or_revoked_does_not_verify() {
    let host = host_with(one_key(), Arc::default(), true, LATER);
    let late = host.issued("e-1");
    let expired = config(vec![issuer_key(
        "key-1",
        7,
        KEY_1,
        Some("2027-01-01T00:00:00Z"),
    )]);
    let verdict = host_with(expired, Arc::default(), true, LATER).verify(&late, None);
    assert_eq!(
        verdict,
        "The credential is not valid: its issuer's key did:web:iriref.org#key-1 had expired at \
         2027-01-01T00:00:00Z, before its validFrom.\n\
         The issuer's signature and the dates: checking stopped at the reason above.\n\
         The subject: not checked; no account was given.\n\
         Withdrawal: not checked; status lists are not built yet."
    );
    let mut revoked = one_key();
    revoked.issuers[0].keys[0].revoked = true;
    let verdict = host_with(revoked, Arc::default(), true, LATER).verify(&late, None);
    assert!(verdict.contains("was revoked"), "{verdict}");
}

#[test]
fn a_proof_by_a_key_that_is_not_the_issuers_does_not_verify() {
    let host = host();
    // Signed with a did:key the signer controls, but claiming iriref.org as its issuer.
    let mut credential = host.issued("e-1");
    let proof = credential.as_object_mut().unwrap().remove("proof").unwrap();
    let stranger = signing(13);
    let did = did_key_encode(&stranger.verifying_key());
    struct Key(SigningKey);
    impl Signer for Key {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
            use ed25519_dalek::Signer as _;
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
    }
    let mk = did.trim_start_matches("did:key:");
    let options = ProofOptions {
        created: proof["created"].as_str().unwrap().into(),
        verification_method: format!("{did}#{mk}"),
        proof_purpose: "assertionMethod".into(),
    };
    let forged = issue(
        &credential,
        &EddsaRdfc2022,
        &options,
        &Key(stranger.clone()),
    )
    .unwrap();
    let verdict = host.verify(&forged, None);
    assert!(
        verdict.contains("belongs to did:key:")
            && verdict.contains("not to its issuer did:web:iriref.org"),
        "{verdict}"
    );
    // The same credential with the did:key as its issuer verifies: a did:key is its own key.
    credential["issuer"]["id"] = did.clone().into();
    let own = issue(&credential, &EddsaRdfc2022, &options, &Key(stranger)).unwrap();
    let verdict = host.verify(&own, None);
    assert!(valid(&verdict), "{verdict}");
}

#[test]
fn an_unknown_did_web_key_is_never_fetched() {
    let host = host();
    let mut credential = host.issued("e-1");
    credential["issuer"]["id"] = "did:web:elsewhere.example".into();
    credential["proof"]["verificationMethod"] = "did:web:elsewhere.example#key-1".into();
    let verdict = host.verify(&credential, None);
    assert!(
        verdict.contains("is not in this verifier's key history, and keys are never fetched"),
        "{verdict}"
    );
}

#[test]
fn a_changed_credential_does_not_verify_and_malformed_input_is_refused() {
    let host = host();
    let mut credential = host.issued("e-1");
    credential["name"] = "Advanced RDF".into();
    let verdict = host.verify(&credential, None);
    assert!(
        verdict.contains("does not match the issuer's key"),
        "{verdict}"
    );
    let request = Request::new(Verb::Source, Iri::parse(VERIFY).unwrap())
        .with_arg("in", ArgRef::Inline(b"not json".to_vec()));
    let err = host.run(request, &none()).unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument { ref name, .. } if name == "in"),
        "{err:?}"
    );
    let request = Request::new(Verb::Source, Iri::parse(VERIFY).unwrap())
        .with_arg("in", ArgRef::Inline(credential.to_string().into_bytes()))
        .with_arg("now", ArgRef::Inline(b"2026-11-27T12:00:00".to_vec()));
    let err = host.run(request, &none()).unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument { ref name, .. } if name == "now"),
        "{err:?}"
    );
}

#[test]
fn verify_takes_the_kernel_clock_when_no_clock_is_given() {
    let host = host();
    let mut credential = host.issued("e-1");
    credential.as_object_mut().unwrap().remove("proof");
    credential["validUntil"] = "2026-11-27T11:00:00Z".into();
    // Re-sign with the issuer's key so only the window is wrong.
    struct Key(SigningKey);
    impl Signer for Key {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
            use ed25519_dalek::Signer as _;
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
    }
    let options = ProofOptions {
        created: "2026-11-27T10:00:00Z".into(),
        verification_method: "did:web:iriref.org#key-1".into(),
        proof_purpose: "assertionMethod".into(),
    };
    credential["validFrom"] = "2026-11-27T10:00:00Z".into();
    let secured = issue(&credential, &EddsaRdfc2022, &options, &Key(signing(7))).unwrap();
    let verdict = host.verify(&secured, None);
    assert!(
        verdict.contains("its validity period has ended"),
        "{verdict}"
    );
    let verdict = host.verify(&secured, Some("2026-11-27T10:30:00Z"));
    assert!(valid(&verdict), "{verdict}");
}

#[test]
fn a_bad_configuration_is_refused_with_a_sentence() {
    let mut bad = one_key();
    bad.issuers[0].did = "https://iriref.org".into();
    let err = space(bad, Arc::new(MemoryAtoms::default())).err().unwrap();
    assert_eq!(
        err.to_string(),
        "The issuer \"iriref\" must have a did:web identifier, not \"https://iriref.org\"."
    );
    let mut bad = one_key();
    bad.completion = "urn:learn:enrollment".into();
    let err = space(bad, Arc::new(MemoryAtoms::default())).err().unwrap();
    assert_eq!(
        err.to_string(),
        "The completion template \"urn:learn:enrollment\" has no {enrollment}; add it."
    );
}

/// The issuer's key names its cryptosuite in configuration, and the space issues and verifies
/// with it: a second suite (test-only) takes the path a post-quantum suite will.
#[test]
fn an_issuer_key_issues_and_verifies_with_the_cryptosuite_configured_for_it() {
    let mut config = one_key();
    config.issuers[0].keys[0].cryptosuite = TEST_SUITE.into();
    let suites = Suites::default().with(TestSuite::new());
    let host = host_with_suites(config, Arc::default(), true, NOW, suites);
    let credential = host.issued("e-1");
    assert_eq!(credential["proof"]["cryptosuite"], TEST_SUITE);
    assert_eq!(
        host.verify(&credential, Some("2026-11-28T00:00:00Z")),
        "The credential is valid: its test-rdfc-2026 proof matches the issuer's key, and it is \
         within its validity period.\n\
         The issuer's signature: checked; its test-rdfc-2026 proof matches the issuer's key.\n\
         The dates: checked; it is within its validity period.\n\
         The subject: not checked; no account was given.\n\
         Withdrawal: not checked; status lists are not built yet."
    );

    // A host that does not support the suite refuses it, naming it and what it supports.
    let eddsa_only = host_with(one_key(), Arc::default(), true, NOW);
    assert_eq!(
        eddsa_only.verify(&credential, Some("2026-11-28T00:00:00Z")),
        "The credential is not valid: its proof's cryptosuite \"test-rdfc-2026\" is not one this \
         verifier supports; it supports eddsa-rdfc-2022.\n\
         The issuer's signature and the dates: checking stopped at the reason above.\n\
         The subject: not checked; no account was given.\n\
         Withdrawal: not checked; status lists are not built yet."
    );
}

#[test]
fn a_key_verifies_only_proofs_of_the_cryptosuite_it_is_configured_for() {
    // Both suites read Ed25519 keys, but key-1 is configured for eddsa-rdfc-2022 only: a proof
    // made with it under the test suite is refused by the key history, not by the arithmetic.
    let suites = Suites::default().with(TestSuite::new());
    let host = host_with_suites(one_key(), Arc::default(), true, NOW, suites);
    let mut unsecured = host.issued("e-1");
    unsecured.as_object_mut().unwrap().remove("proof");
    struct Key(SigningKey);
    impl Signer for Key {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
            use ed25519_dalek::Signer as _;
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
    }
    let options = ProofOptions {
        created: "2026-11-27T12:00:00Z".into(),
        verification_method: "did:web:iriref.org#key-1".into(),
        proof_purpose: "assertionMethod".into(),
    };
    let other = issue(&unsecured, &TestSuite::new(), &options, &Key(signing(7))).unwrap();
    assert_eq!(
        host.verify(&other, Some("2026-11-28T00:00:00Z")),
        "The credential is not valid: its issuer's key did:web:iriref.org#key-1 signs with \
         eddsa-rdfc-2022, not with its proof's cryptosuite \"test-rdfc-2026\".\n\
         The issuer's signature and the dates: checking stopped at the reason above.\n\
         The subject: not checked; no account was given.\n\
         Withdrawal: not checked; status lists are not built yet."
    );
}

#[test]
fn a_configured_cryptosuite_the_host_lacks_or_the_signer_cannot_use_is_refused() {
    let mut config = one_key();
    config.issuers[0].keys[0].cryptosuite = "mldsa44-rdfc-2024".into();
    let err = space(config, Arc::new(MemoryAtoms::default()))
        .err()
        .unwrap();
    assert_eq!(
        err.to_string(),
        "The key did:web:iriref.org#key-1 names the cryptosuite \"mldsa44-rdfc-2024\", which \
         this host does not support; it supports eddsa-rdfc-2022."
    );

    let mut config = one_key();
    config.issuers[0].keys[0].public_key_multibase = "zNotAMultikey".into();
    let err = space(config, Arc::new(MemoryAtoms::default()))
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.starts_with(
            "The key did:web:iriref.org#key-1 is not a key for eddsa-rdfc-2022: it is not an \
             Ed25519 Multikey"
        ),
        "{err}"
    );

    // The key type comes from the suite: one that asks for ES256 refuses ikigai-sign's Ed25519
    // signature rather than assume it.
    const ES256_SUITE: &str = "test-es256-rdfc-2026";
    let mut config = one_key();
    config.issuers[0].keys[0].cryptosuite = ES256_SUITE.into();
    let suites = Suites::default().with(TestSuite {
        name: ES256_SUITE,
        algorithm: "ES256",
    });
    let host = host_with_suites(config, Arc::default(), true, NOW, suites);
    host.complete("e-1", true);
    let err = host
        .issue("e-1", &holder_did(), &issuer_grant())
        .unwrap_err();
    assert!(
        err.to_string().contains(
            "The key urn:secret:credential:issuer:iriref:key-1 is not an ES256 key; \
             test-es256-rdfc-2026 needs one."
        ),
        "{err}"
    );
    assert!(host.store.issued_for("e-1").is_none());
}

/// Every `https://ikigai-rs.dev/ns/credential#` term the module emits, in its log line or in a
/// credential, is declared in its vocabulary with a type, a label and a comment; the vocabulary
/// carries the crate version; and ikigai-log, extended with it, claims every column of the line.
#[test]
fn every_credential_term_the_module_emits_is_declared() {
    use oxrdfio::{RdfFormat, RdfParser};
    const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    const LABEL: &str = "http://www.w3.org/2000/01/rdf-schema#label";
    const COMMENT: &str = "http://www.w3.org/2000/01/rdf-schema#comment";
    const VERSION: &str = "http://www.w3.org/2002/07/owl#versionInfo";
    let quads: Vec<_> = RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(ikigai_credential::VOCABULARY_TTL.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let says = |subject: &str, predicate: &str| -> Vec<String> {
        quads
            .iter()
            .filter(|q| {
                matches!(&q.subject, oxrdf::NamedOrBlankNode::NamedNode(n) if n.as_str() == subject)
                    && q.predicate.as_str() == predicate
            })
            .map(|q| match &q.object {
                oxrdf::Term::Literal(l) => l.value().to_owned(),
                other => other.to_string(),
            })
            .collect()
    };
    let ontology = ikigai_credential::VOCABULARY_NS.trim_end_matches('#');
    assert_eq!(says(ontology, VERSION), [env!("CARGO_PKG_VERSION")]);

    let host = host();
    host.complete("e-1", true);
    let atom = host.issue("e-1", &holder_did(), &issuer_grant()).unwrap();
    let credential = host
        .read(atom.trim(), &Capability::scoped([CAP_READ]))
        .unwrap();
    let log = host.log.lock().unwrap().clone();
    let emitted = format!("{ISSUANCE_CLASS} {} {}", log.join("\n"), credential);
    let mut terms: Vec<&str> = emitted
        .match_indices(ikigai_credential::VOCABULARY_NS)
        .map(|(at, _)| {
            let rest = &emitted[at..];
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || "#:/._-".contains(c)))
                .unwrap_or(rest.len());
            &rest[..end]
        })
        .collect();
    terms.sort_unstable();
    terms.dedup();
    assert_eq!(terms, [ISSUANCE_CLASS], "{emitted}");
    for term in terms {
        for predicate in [RDF_TYPE, LABEL, COMMENT] {
            assert_eq!(says(term, predicate).len(), 1, "{term} {predicate}");
        }
    }

    let vocabulary = log_vocabulary();
    assert!(vocabulary.is_a(ISSUANCE_CLASS, "https://ikigai-rs.dev/ns/log#Entry"));
    let line = log
        .iter()
        .find(|line| line.contains(ISSUANCE_CLASS))
        .expect("one issuance line");
    for column in line.split(' ').skip(3) {
        let (key, _) = column.split_once('=').expect("a key=value column");
        let declared = vocabulary.key(key).map(|k| k.property.as_str());
        assert!(declared.is_some(), "{key} is undeclared in {line}");
        for (ours, property) in [("enrollment", "enrollment"), ("issuer", "issuer")] {
            if key == ours {
                assert_eq!(
                    declared,
                    Some(format!("{}{property}", ikigai_credential::VOCABULARY_NS).as_str())
                );
            }
        }
    }
}

#[test]
fn malformed_signer_values_and_key_mismatch_have_distinct_refusals() {
    let cases = [
        (None, "The signing service urn:sign:sign returned no sig:value; fix the signing service."),
        (Some("%%%"), "The signing service urn:sign:sign returned a sig:value that is not valid base64; fix the signing service."),
        (Some("AQ=="), "The signing service urn:sign:sign returned a sig:value of the wrong length for eddsa-rdfc-2022; fix the signing service."),
    ];
    for (value, expected) in cases {
        let value = value
            .map(|v| format!("<urn:test> <{}> \"{v}\" .", ikigai_sign::SIG_VALUE))
            .unwrap_or_default();
        let graph = format!(
            "<urn:test> <{}> \"Ed25519\" . {value}",
            ikigai_sign::SIG_ALGORITHM
        );
        let host = host_with_signer(
            one_key(),
            Arc::default(),
            false,
            NOW,
            Suites::default(),
            Some(graph.into_bytes()),
        );
        host.complete("e-1", true);
        let error = host
            .issue("e-1", &holder_did(), &issuer_grant())
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
    let host = host_with(
        config(vec![issuer_key("key-1", 9, KEY_1, None)]),
        Arc::default(),
        true,
        NOW,
    );
    host.complete("e-1", true);
    let error = host
        .issue("e-1", &holder_did(), &issuer_grant())
        .unwrap_err()
        .to_string();
    let expected = format!(
        "The key {KEY_1} does not match the issuer's published key {}; fix the key history.",
        multikey_encode(&signing(9).verifying_key())
    );
    assert!(error.contains(&expected), "{error}");
}

// ---- a learner's public AT Protocol account as the subject (ledger #5451) ---------------------

const PLC: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const WEB: &str = "did:web:learner.example.org";

fn account_valid(account: &str) -> String {
    format!(
        "The credential is valid: its eddsa-rdfc-2022 proof matches the issuer's key, and it is \
         within its validity period.\n\
         The issuer's signature: checked; its eddsa-rdfc-2022 proof matches the issuer's key.\n\
         The dates: checked; it is within its validity period.\n\
         The subject: checked; it is the account {account}.\n\
         Withdrawal: not checked; status lists are not built yet."
    )
}

#[test]
fn a_did_plc_account_the_learner_chose_is_the_subject_and_verifies() {
    let host = host();
    let credential = host.issued_to_account("e-1", PLC);
    assert_eq!(credential["credentialSubject"]["id"], PLC);
    assert_eq!(
        credential["credentialSubject"]["identifier"][0]["identityHash"],
        "Ada Lovelace"
    );
    assert_eq!(
        credential["credentialSubject"]["identifier"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut unsecured = credential.clone();
    unsecured.as_object_mut().unwrap().remove("proof");
    assert!(!canonicalize(&unsecured).unwrap().contains("_:"));
    assert_eq!(
        host.verify_for(&credential, Some(PLC)).unwrap(),
        account_valid(PLC)
    );
    // With no account given, the subject is said to be unchecked.
    assert!(host
        .verify_for(&credential, None)
        .unwrap()
        .contains("\nThe subject: not checked; no account was given.\n"));
    // The log line never carries the account.
    let log = host.log.lock().unwrap().clone();
    assert_eq!(
        log.iter()
            .filter(|line| line.contains(ISSUANCE_CLASS))
            .count(),
        1,
        "{log:#?}"
    );
    assert!(log.iter().all(|line| !line.contains(PLC)), "{log:?}");
}

#[test]
fn a_did_web_account_the_learner_chose_is_the_subject_and_verifies() {
    let host = host();
    let credential = host.issued_to_account("e-1", WEB);
    assert_eq!(credential["credentialSubject"]["id"], WEB);
    assert_eq!(
        host.verify_for(&credential, Some(WEB)).unwrap(),
        account_valid(WEB)
    );
}

#[test]
fn a_copy_whose_subject_is_another_account_is_not_valid_for_this_account() {
    let host = host();
    let credential = host.issued_to_account("e-1", PLC);
    let other = "did:plc:abcdefghijklmnopqrstuvwx";
    assert_eq!(
        host.verify_for(&credential, Some(other)).unwrap(),
        format!(
            "The credential is not valid: its subject is another account than {other}.\n\
             The issuer's signature: checked; it matches the issuer's key.\n\
             The dates: checked; it is within its validity period.\n\
             The subject: checked; it is \"{PLC}\", not the account {other}.\n\
             Withdrawal: not checked; status lists are not built yet."
        )
    );
    // A did:key subject is not any account.
    let keyed = host.issued("e-2");
    let verdict = host.verify_for(&keyed, Some(PLC)).unwrap();
    assert!(
        verdict.starts_with(&format!(
            "The credential is not valid: its subject is another account than {PLC}."
        )),
        "{verdict}"
    );
    // A changed subject breaks the signature, so the subject is not checked.
    let mut changed = credential.clone();
    changed["credentialSubject"]["id"] = other.into();
    let verdict = host.verify_for(&changed, Some(other)).unwrap();
    assert!(
        verdict.starts_with("The credential is not valid: its proof does not match"),
        "{verdict}"
    );
    assert!(
        verdict.contains("\nThe issuer's signature and the dates: checking stopped at the reason above.\nThe subject: not checked, because the credential is not valid.\n"),
        "{verdict}"
    );
}

#[test]
fn an_account_is_named_only_when_the_learner_chose_it_after_the_warning() {
    let host = host();
    host.complete("e-1", true);
    for chosen in [None, Some("false"), Some("yes")] {
        let mut args = vec![("name", "Ada"), ("account", PLC)];
        if let Some(chosen) = chosen {
            args.push(("chosen", chosen));
        }
        match host.issue("e-1", &args, &issuer_grant()).unwrap_err() {
            CoreError::InvalidArgument { name, detail } => {
                assert_eq!(name, "chosen");
                assert_eq!(
                    detail,
                    format!(
                        "The account is named only when the learner chose it, after this \
                         warning: {ACCOUNT_WARNING} Give chosen=true once they have."
                    )
                );
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        ACCOUNT_WARNING,
        "Anyone can connect this credential to the account, and a copy may remain after you \
         delete it."
    );
    // chosen without an account, and an account beside a did:key, are refused.
    let did = holder();
    for args in [
        vec![("name", "Ada"), ("did", did.as_str()), ("chosen", "true")],
        vec![
            ("name", "Ada"),
            ("did", did.as_str()),
            ("account", PLC),
            ("chosen", "true"),
        ],
    ] {
        assert!(matches!(
            host.issue("e-1", &args, &issuer_grant()).unwrap_err(),
            CoreError::InvalidArgument { .. }
        ));
    }
    assert!(host.store.issued_for("e-1").is_none());
}

#[test]
fn account_forms_are_checked_with_no_network() {
    let forms: Value =
        serde_json::from_str(include_str!("vector/atproto-account/forms.json")).unwrap();
    for did in forms["accepted"].as_array().unwrap() {
        let did = did.as_str().unwrap();
        assert_eq!(check_account(did), Ok(()), "{did}");
    }
    for did in forms["refused"].as_array().unwrap() {
        let did = did.as_str().unwrap();
        assert!(check_account(did).is_err(), "{did}");
    }
    let long = format!("did:web:{}.org", "a.".repeat(130));
    assert_eq!(
        check_account(&long).unwrap_err(),
        "The account is longer than 261 characters; an account is a did:plc such as \
         did:plc:ewvi7nxzyoun6zhxrhs64oiz, or a did:web such as did:web:example.org."
    );
    assert_eq!(
        check_account("did:plc:ewvi7nxzyoun6zhxrhs64oi").unwrap_err(),
        "The account \"did:plc:ewvi7nxzyoun6zhxrhs64oi\" is not a did:plc: after did:plc: come \
         24 characters of a to z and 2 to 7; an account is a did:plc such as \
         did:plc:ewvi7nxzyoun6zhxrhs64oiz, or a did:web such as did:web:example.org."
    );
    assert_eq!(
        check_account("did:web:example.org:user:alice").unwrap_err(),
        "The account \"did:web:example.org:user:alice\" is not a did:web the AT Protocol \
         accepts: after did:web: comes a lowercase hostname, with no port and no path; an \
         account is a did:plc such as did:plc:ewvi7nxzyoun6zhxrhs64oiz, or a did:web such as \
         did:web:example.org."
    );
    assert_eq!(
        check_account("did:key:z6Mk").unwrap_err(),
        "The account \"did:key:z6Mk\" is neither a did:plc nor a did:web; an account is a \
         did:plc such as did:plc:ewvi7nxzyoun6zhxrhs64oiz, or a did:web such as \
         did:web:example.org."
    );

    // A malformed account is refused at issue and at verify, and nothing is issued.
    let host = host();
    host.complete("e-1", true);
    let malformed = "did:plc:EWVI7NXZYOUN6ZHXRHS64OIZ";
    match host
        .issue(
            "e-1",
            &[("name", "Ada"), ("account", malformed), ("chosen", "true")],
            &issuer_grant(),
        )
        .unwrap_err()
    {
        CoreError::InvalidArgument { name, detail } => {
            assert_eq!(name, "account");
            assert_eq!(detail, check_account(malformed).unwrap_err());
        }
        other => panic!("{other:?}"),
    }
    assert!(host.store.issued_for("e-1").is_none());
    let credential = host.issued_to_account("e-2", PLC);
    assert!(matches!(
        host.verify_for(&credential, Some(malformed)).unwrap_err(),
        CoreError::InvalidArgument { name, .. } if name == "account"
    ));
}

/// A credential about two subjects is not one account's, even when one of the two is the account.
#[test]
fn a_credential_with_two_subjects_is_not_one_accounts() {
    struct Key(SigningKey);
    impl Signer for Key {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
            use ed25519_dalek::Signer as _;
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
    }
    let host = host();
    let mut unsecured = host.issued_to_account("e-1", PLC);
    unsecured.as_object_mut().unwrap().remove("proof");
    let first = unsecured["credentialSubject"].clone();
    let mut second = first.clone();
    second["id"] = WEB.into();
    unsecured["credentialSubject"] = json!([first, second]);
    let options = ProofOptions {
        created: "2026-11-27T12:00:00Z".into(),
        verification_method: "did:web:iriref.org#key-1".into(),
        proof_purpose: "assertionMethod".into(),
    };
    let two = issue(&unsecured, &EddsaRdfc2022, &options, &Key(signing(7))).unwrap();
    let verdict = host.verify_for(&two, Some(PLC)).unwrap();
    assert!(
        verdict.starts_with(&format!(
            "The credential is not valid: its subject is not the account {PLC}."
        )) && verdict.contains(&format!(
            "\nThe subject: checked; the credential does not name exactly one subject, so it is not the account {PLC}.\n"
        )),
        "{verdict}"
    );
}
