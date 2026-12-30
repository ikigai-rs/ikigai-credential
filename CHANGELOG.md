# Changelog

## Unreleased

- A learner may choose their public AT Protocol account as the subject (ledger #5451, decided
  by the owner on 2026-12-29). The issue Sink takes `account`, a `did:plc` or a hostname-level
  `did:web`, as `credentialSubject.id`, only with `chosen=true`; without it the refusal carries
  the one warning, `ACCOUNT_WARNING`: "Anyone can connect this credential to the account, and a
  copy may remain after you delete it." The form and length are checked with no network
  (`check_account`, `LONGEST_ACCOUNT`); whether the reader controls the account is not. The
  default is unchanged: a `did:key` the holder controls, or a salted, hashed email.
- Breaking: the verifier answers the verdict, then one line for each check: the issuer's
  signature, the dates, the subject (checked against `account` when the caller gives one, and a
  copy whose subject is another account is not valid for it) and withdrawal, "not checked"
  until the status lists exist (ledger #4146). The closing "Its status was not checked: status
  lists are not built yet." is replaced by the withdrawal line.

## 0.3.0

- The cryptosuite is a parameter (ledger #4708). `Cryptosuite` is what a `*-rdfc-*` Data
  Integrity suite contributes; `EddsaRdfc2022` is the one implemented; `Suites` is the set a
  host issues and verifies with.
- Breaking: `issue` takes the suite; `verify` takes the `Suites` and dispatches on the proof's
  `cryptosuite`, refusing one not among them with a sentence naming it and the supported list;
  its `key_as_of` answers a Multikey, which the suite decodes. `Signer::sign` answers a
  `Vec<u8>`, since a post-quantum signature is not 64 bytes. `Verdict::Valid` names the suite.
  `CRYPTOSUITE` is gone: use `EddsaRdfc2022::NAME`.
- Breaking: `resource::IssuerKey` has a `cryptosuite`, checked against the host's suites at
  configuration; the key algorithm the issue Sink accepts from `urn:sign:sign` is the suite's.
  `resource::space_with` takes the suites; `resource::space` uses `Suites::default()`.

## 0.2.0

- moved to ikigai-core 0.5.7.
