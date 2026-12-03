# Changelog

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
