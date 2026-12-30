# Accessibility

How this repository approaches accessibility: what it emits that people read, the standard we
aim at, the evidence that exists today and what it does not cover, the barriers we know about,
and how to report one. It is a working agreement for contributors, maintainers and coding agents.
It is not a conformance claim, an Accessibility Conformance Report or a VPAT, and it is not legal
advice.

Adapted from the [ACCESSIBILITY.md template](https://github.com/mgifford/ACCESSIBILITY.md)
(MIT).

## Project information

| Field | Value |
|---|---|
| Project | ikigai-credential: a Rust library that issues and verifies verifiable credentials as ikigai resources |
| Published at | not published: a scaffold |
| Owner | the maintainers of this repository |
| Report a barrier | [a GitHub issue](https://github.com/ikigai-rs/ikigai-credential/issues/new) |
| Private channel | [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-credential/security/advisories/new), for anything security-sensitive |
| Target | WCAG 2.2 Level AA, for any page or terminal that presents this output |
| Status | Evaluation in progress. No conformance claim. |
| Last reviewed | 2026-12-30 |
| Next review | when the crate first emits an error sentence, a verdict, the credential page or terminal text |

## Commitment

A credential is something a person shows to others: an employer, a colleague, a reviewer, any of
whom may use a screen reader, magnification or a keyboard alone. A credential page or a verdict
that carries its meaning only in a badge image, a check mark or a color keeps them from learning
what was attested. So every verdict will be a sentence that says what was checked and what was
found, the credential page will state in text what the credential attests and what it does not,
every value a person copies will have a labeled control of its own, and this file will say what
has not been tested.

## Scope

### In scope

- **Verification verdicts** (`Verdict::sentence`): one sentence that says what was checked and
  what was found, for example "The credential is not valid: its validity period has ended."
  Tested in `crates/ikigai-credential/tests/eddsa_rdfc_2022.rs` (`the_validity_window_is_checked`).
  A valid verdict names the cryptosuite it checked, for example "The credential is valid: its
  eddsa-rdfc-2022 proof matches the issuer's key, and it is within its validity period."
- **Cryptosuite sentences**: a proof of a cryptosuite the verifier does not support is refused
  naming it and the supported list, for example "The credential is not valid: its proof's
  cryptosuite \"mldsa44-rdfc-2024\" is not one this verifier supports; it supports
  eddsa-rdfc-2022 and test-rdfc-2026." (the list reads "a", "a and b", "a, b and c", or "none");
  "its proof names no cryptosuite; this verifier supports eddsa-rdfc-2022."; and "its issuer's
  key did:web:iriref.org#key-1 is not a key for eddsa-rdfc-2022: …". The cryptosuite named comes
  from the request, so it is repeated quoted, with control characters escaped, and cut at 64
  characters ("(cut at 64 characters)"). Tested in `crates/ikigai-credential/tests/cryptosuite.rs`
  (`an_unknown_cryptosuite_is_refused_naming_it_and_the_supported_list`,
  `a_proof_with_no_cryptosuite_is_refused_naming_the_supported_list`,
  `an_unknown_cryptosuite_is_repeated_escaped_and_cut`,
  `a_key_the_suite_cannot_read_is_refused_naming_the_suite`).
- **Refusal sentences** (`Error`): one sentence naming what was wrong and what to do, for example
  "The credential has a node without an id; give every node an id before issuing." Tested in the
  same file (`a_node_without_an_id_is_refused`). Date-time sentences name the field and the value
  and say what form is expected, for example "The credential is not valid: its validFrom
  \"2026-11-01T00:00:00\" has no timezone; a date-time stamp needs Z or an offset such as
  +02:00." Tested in the same file (`a_date_time_with_no_timezone_is_refused`). Sentences from JSON-LD expansion are passed
  through from the `json-ld` crate and are not yet rewritten into plain language.

- **Resource sentences** (`resource`): the issue Sink's refusals, for example "Enrollment e-1
  has not met its release's completion rule, so no credential is issued." and "Enrollment e-1
  already has its credential, urn:credential:id:…; a credential is issued once."; the verifier's
  verdict, followed by one line per check (see "Verifier lines" below), and its
  key-history findings, for example "The credential is not valid: its issuer's key
  did:web:iriref.org#key-1 had expired at 2027-01-01T00:00:00Z, before its validFrom.", "its
  proof's key … belongs to …, not to its issuer …." and "its issuer's key … is not in this
  verifier's key history, and keys are never fetched." and "its issuer's key … signs with
  eddsa-rdfc-2022, not with its proof's cryptosuite \"test-rdfc-2026\"."; the issue Sink's
  refusal of a signature of another algorithm than the key's cryptosuite needs, "The key … is
  not an ES256 key; test-es256-rdfc-2026 needs one."; and configuration refusals, for example
  "The completion template \"urn:learn:enrollment\" has no {enrollment}; add it." and "The key
  did:web:iriref.org#key-1 names the cryptosuite \"mldsa44-rdfc-2024\", which this host does
  not support; it supports eddsa-rdfc-2022." Tested in
  `crates/ikigai-credential/tests/resources.rs` (`issue_is_sealed_until_the_completion_rule_holds`,
  `an_enrollment_is_issued_once`, `a_key_used_after_its_expiry_or_revoked_does_not_verify`,
  `a_bad_configuration_is_refused_with_a_sentence`,
  `a_key_verifies_only_proofs_of_the_cryptosuite_it_is_configured_for`,
  `a_configured_cryptosuite_the_host_lacks_or_the_signer_cannot_use_is_refused`). When the issuance's log entry cannot be
  written, the Sink says "The credential … was issued, but its urn:log:write entry failed: …."
  (not yet exercised by a test).
- **Verifier lines** (ledger #5451): after the verdict sentence, one line per check, each
  starting with what was checked, then whether it was checked and what was found:
  "The issuer's signature: checked; its eddsa-rdfc-2022 proof matches the issuer's key.",
  "The dates: checked; it is within its validity period.", or, when the verdict is not valid,
  "The issuer's signature and the dates: checking stopped at the reason above."; "The subject:
  checked; it is the account did:plc:….", "The subject: checked; it is \"did:plc:…\", not the
  account did:plc:….", "The subject: checked; the credential does not name exactly one subject,
  so it is not the account did:plc:….", "The subject: not checked; no account was given." or "The subject: not
  checked, because the credential is not valid."; and always "Withdrawal: not checked; status
  lists are not built yet." A copy whose subject is another account reads "The credential is not
  valid: its subject is another account than did:plc:…." The subject repeated from the request is
  quoted with control characters escaped and cut at 64 characters. Lines are separated by a line
  feed, so a screen reader pauses between them and `grep` finds each. Tested in
  `crates/ikigai-credential/tests/resources.rs`
  (`a_did_plc_account_the_learner_chose_is_the_subject_and_verifies`,
  `a_did_web_account_the_learner_chose_is_the_subject_and_verifies`,
  `a_copy_whose_subject_is_another_account_is_not_valid_for_this_account`,
  `a_credential_with_two_subjects_is_not_one_accounts`,
  `a_key_used_after_its_expiry_or_revoked_does_not_verify`).
- **The account warning and account refusals** (ledger #5451): the one warning shown before a
  learner chooses their public account as the subject, `ACCOUNT_WARNING`: "Anyone can connect
  this credential to the account, and a copy may remain after you delete it." It is the end of
  the issue Sink's `account` argument description, and the refusal when the choice is not
  confirmed: "The account is named only when the learner chose it, after this warning: Anyone
  can connect this credential to the account, and a copy may remain after you delete it. Give
  chosen=true once they have." The form refusals name the account, say what form is expected and
  give an example, for example "The account \"did:web:example.org:user:alice\" is not a did:web
  the AT Protocol accepts: after did:web: comes a lowercase hostname, with no port and no path;
  an account is a did:plc such as did:plc:ewvi7nxzyoun6zhxrhs64oiz, or a did:web such as
  did:web:example.org.", "The account … is not a did:plc: after did:plc: come 24 characters of a
  to z and 2 to 7; …", "The account … is neither a did:plc nor a did:web; …" and "The account
  is longer than 261 characters; …". Also "The chosen argument goes with an account; give the
  account the learner chose, or leave chosen out." and "Give one of did, email or account, not
  more." Tested in `crates/ikigai-credential/tests/resources.rs`
  (`an_account_is_named_only_when_the_learner_chose_it_after_the_warning`,
  `account_forms_are_checked_with_no_network`) and in `src/resource.rs`
  (`the_account_summary_carries_the_warning`).
- **Signer-fault refusals**: the issue Sink says "The signing service urn:sign:sign returned
  no sig:value; fix the signing service.", "The signing service urn:sign:sign returned a
  sig:value that is not valid base64; fix the signing service.", or "The signing service
  urn:sign:sign returned a sig:value of the wrong length for eddsa-rdfc-2022; fix the signing
  service." A signature that fails verification instead directs the operator to the key history.
  Tested in `crates/ikigai-credential/tests/resources.rs`
  (`malformed_signer_values_and_key_mismatch_have_distinct_refusals`).
- **The issuance log line** (ikigai-log's grammar, read by operators with `grep`): `<stamp>
  <https://ikigai-rs.dev/ns/credential#Issuance> <credential IRI> principal=… enrollment=…
  issuer=…`. Tested in `crates/ikigai-credential/tests/resources.rs`
  (`each_issuance_is_one_attributed_log_line_without_the_subject`).

Still planned: the public credential page with its in-browser Verify button and copy controls.

### Not ours to fix, still ours to report

The badge image and description an issuer supplies: the page can only carry the alternative text
the issuer wrote, and will show in text that it is missing rather than hide it. Other verifiers'
and wallets' presentation of a credential issued here.

## The rules that output follows

When output arrives, it follows the rules ikigai's other libraries follow: one sentence per
refusal that names what was wrong and what to do; no meaning carried by color, symbols or
alignment alone; no terminal control characters from untrusted input; American English.

## Conformance status

No conformance claim. The output today is sentences only; no page exists to evaluate yet.

## Evidence

| Check | Result | Evidence |
|---|---|---|
| Refusal and verdict sentences pinned by tests | Pass | `tests/eddsa_rdfc_2022.rs`, `tests/cryptosuite.rs` and `tests/resources.rs` assert the sentences listed under "In scope" |
| Verifier lines and account sentences pinned by tests | Pass | `tests/resources.rs` asserts the full verifier answer for a did:plc, a did:web and another account's copy, the warning and each form refusal |
| Verifier lines read by a screen reader | Blocked | no screen-reader session has been run on terminal output |
| Credential page checked in a browser and by an automated engine | Blocked | no credential page exists yet |
| Credential page read by a screen reader | Blocked | no credential page exists yet; no screen-reader session has been run |

**No screen reader or other assistive technology has been used to test this repository.**

## Known limitations

- Refusals that ikigai-core raises before this module runs (a missing grant, a missing argument)
  are in ikigai-core's words, not this file's.
- Sentences from JSON-LD expansion are passed through from the `json-ld` crate and are not yet
  plain language.

## Contributor requirements

A pull request that adds output people read lists it under "In scope" above, pins it in a test,
and fills the pull request's `## Accessibility` section with a result for every check: Pass, Fail
or Blocked, with its evidence.

## Reporting a barrier

[Open an issue](https://github.com/ikigai-rs/ikigai-credential/issues/new) and put "accessibility"
in its title. Useful details: what you were trying to do, what happened and what you expected,
whether you found a way around it, and your tools and any assistive technology, if you are
comfortable sharing them. You never need to disclose a disability. We aim to acknowledge within
7 days.

Anything security-sensitive, or anything you would rather not post publicly, goes through
[private vulnerability reporting](https://github.com/ikigai-rs/ikigai-credential/security/advisories/new).
If neither route works for you, say so in whichever you can reach and we will find another.

## Ownership and review

The maintainers of this repository own this file and review it whenever the crate first emits
output people read.

### Change history

- 2026-11-26: first version, for the scaffold.
- 2026-11-27: the date-time sentences for `validFrom`, `validUntil` and the verifier's clock.
- 2026-11-27: the resource sentences: the issue Sink's refusals, the verifier's verdict and key-history findings, and configuration refusals.
- 2026-11-27: the issuance log line and the sentence for a log entry that could not be written.
- 2026-12-03: the cryptosuite sentences: a valid verdict names its suite; an unsupported or
  missing cryptosuite is refused naming it and the supported list; a key configured for another
  suite, a key the suite cannot read, and a signature of another algorithm.
- 2026-12-30: the verifier's lines, one per check, replacing the closing status sentence; the
  account warning and the account refusals (ledger #5451).

## References

- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
- [ikigai-cli's ACCESSIBILITY.md](https://github.com/ikigai-rs/ikigai-cli/blob/main/ACCESSIBILITY.md), the model this file follows
