# AT Protocol account DIDs: accepted and refused forms

These vectors are written for this repository; they are not published by the W3C, 1EdTech or
the AT Protocol. Each form follows a published rule:

- `did:plc`: `did:plc:` and 24 characters of lowercase base32 (`a`-`z`, `2`-`7`), as the
  [did:plc method specification](https://web.plc.directory/spec/v0.1/did-plc) defines it.
- `did:web`: the [AT Protocol's DID page](https://atproto.com/specs/did) accepts only
  hostname-level `did:web`, with no path, and no port outside local development. This crate
  also refuses a single-label host, an uppercase host and an IP address.

`forms.json` is read by `tests/resources.rs` (`account_forms_are_checked_with_no_network`).
Beyond `forms.json`, a `did:web` hostname longer than 253 characters is refused in the same test.
