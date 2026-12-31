## [Unreleased]

## [0.8.4] - 2026-12-31

- Security: Each value is now parsed only once for all covered components. A
  field was parsed again for each `;key` or `;sf` component, and the query for
  each `@query-param`, before the signature was verified, so a small request
  with an invalid signature could take several seconds of CPU.

  Components that refer to the same value are now rejected, also when signing.
  A signature could cover one value many times, with e.g. `;bs=1` and `;bs=2`,
  `"x-a"` and `"X-A"`, or `name="a"` and `name="%61"`. The `sf`, `bs`, `req` and
  `tr` parameters are now only valid without a value, and `_` is the same as
  `-` in field names. Reported by
  [sektronium / Failure Labs](https://github.com/sektronium).
  See [GHSA-86x9-pq97-v76j](https://github.com/nomadium/linzer/security/advisories/GHSA-86x9-pq97-v76j).

## [0.8.3] - 2026-12-29

- Security: `Rack::Auth::Signature` now verifies signatures with the
  algorithm configured for the key. The `alg` signature parameter used to
  take precedence, so anyone who knew a public key could use it as an HMAC
  secret and forge signatures that the middleware accepted. Signatures whose
  `alg` differs from the configured one are now rejected, and HMAC keys must
  have `alg: hmac-sha256` in their configuration. Reported by
  [sektronium / Failure Labs](https://github.com/sektronium).
  See [GHSA-m5xj-qq57-7j2j](https://github.com/nomadium/linzer/security/advisories/GHSA-m5xj-qq57-7j2j).

- Security: `@query-param` in Rack requests now only comes from the query.
  A form field with the same name used to override it, so a request could be
  accepted with a query value that was not the signed one. Requests where a
  form field overrides a covered parameter are rejected. Parameters that
  occur more than once in the query can no longer be covered, as RFC 9421,
  section 2.2.8 requires. Reported by
  [sektronium / Failure Labs](https://github.com/sektronium).
  See [GHSA-wr8g-22q5-qm6r](https://github.com/nomadium/linzer/security/advisories/GHSA-wr8g-22q5-qm6r).

- Security: `Rack::Auth::Signature` now processes each request separately. In
  threaded servers, requests handled at the same time could be mixed up, so a
  request with an invalid signature could be accepted while a valid one was
  being verified, and valid requests could be rejected. Found internally and
  also reported by [F1Security Team HLML](https://github.com/HLMLSAMDO).
  See [GHSA-c5hx-9j2j-4m7p](https://github.com/nomadium/linzer/security/advisories/GHSA-c5hx-9j2j-4m7p).

  Instance variables set in methods of the configuration block now last for
  one request only. If you keep used nonces in one, e.g. with
  `@nonces ||= Set.new`, create it directly in the block instead. Otherwise,
  replayed requests are no longer detected. The middleware logs a warning if
  this happens.

## [0.8.2] - 2026-12-07

- Fix `Linzer::HTTP` and the Faraday middleware not sending the
  `Signature-Agent` header that `Linzer::Signature::Profile.web_bot_auth(agent:)`
  adds and signs over, which made verifiers reject the request. Both now
  send every header that signing added or changed. Issue
  [#37](https://github.com/nomadium/linzer/issues/37) reported by
  [frostyhand](https://github.com/frostyhand), fixed in pull request
  [#38](https://github.com/nomadium/linzer/pull/38). The README example
  for this profile also named the module wrongly
  (`Linzer::Signing::Profile`), it's `Linzer::Signature::Profile`.

- Allow net-http 0.10. Pull request
  [#34](https://github.com/nomadium/linzer/pull/34) by
  [dependabot](https://github.com/apps/dependabot).
  When net-http 0.10 or later is installed, `Linzer::HTTP.query` is
  available to send signed `QUERY` requests
  ([RFC 10008](https://www.rfc-editor.org/rfc/rfc10008.html)), since
  that is the first net-http release supporting the method; it's not
  defined with older releases. Note that net-http 0.10 also rejects
  header names containing control characters or colons with
  `ArgumentError`, including the ones passed to
  `Linzer::Message#with_headers`.

- Run unit tests also against the oldest supported net-http release (0.6).

- Support jwt-eddsa 2.0 for JWS/EdDSA keys. Linzer only uses jwt-eddsa
  for raw EdDSA signing and verification, so the 2.0 change to the JWT
  `alg` header it writes doesn't affect it. Pull request
  [#35](https://github.com/nomadium/linzer/pull/35) by
  [dependabot](https://github.com/apps/dependabot).

- Document how to cover the message content with `Content-Digest`
  ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html)), and what
  receivers still have to check themselves.

- Test and benchmark also on Ruby 4.1.0-preview1, and run the benchmarks
  also on ubuntu-26.04, whose OpenSSL supports the native ML-DSA backend.

## [0.8.1] - 2026-08-25

(No major changes since the last beta release, this stable release
bundles the ML-DSA/post-quantum work from both 0.8.1 betas
(`ml_dsa`-gem-backed in beta1, OpenSSL-native and default-preferred in
beta2), completing post-quantum HTTP Message Signatures support and
closing [#28](https://github.com/nomadium/linzer/issues/28), plus a few
unrelated Web Bot Auth fixes.)

- Add ML-DSA-44, ML-DSA-65, and ML-DSA-87 support following the C2SP
  post-quantum HTTP Message Signatures profile, including raw, DER, and PEM
  key loading and strict parameter-set binding.
  Pull request [#29](https://github.com/nomadium/linzer/pull/29)
  by [soatok](https://github.com/soatok).
  It can be used explicitly via `backend: :ml_dsa` by adding the `ml_dsa`
  gem to your own Gemfile and `require "linzer/ml_dsa"` before use.

- Add an OpenSSL-native ML-DSA backend, preferred by default over the
  `ml_dsa` gem whenever this build's OpenSSL actually supports it (all
  three FIPS 204 parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87). Pass
  `backend: :openssl` or `backend: :ml_dsa` to any
  `generate_ml_dsa_*_key`/`new_ml_dsa_*_key` method to select
  explicitly instead of relying on auto-selection; `key.backend`
  reports which one produced a given key.
  Pull request [#33](https://github.com/nomadium/linzer/pull/33)
  by [nomadium](https://github.com/nomadium).
  Since OpenSSL is now the default backend for ML-DSA, `ml_dsa` is no
  longer a hard runtime dependency, so the minimum Ruby version moves
  back down to 2.7.0.

- ML-DSA keys generated or loaded with one backend can now be moved to
  the other: raw public/private key bytes round-trip correctly between
  the OpenSSL-native and `ml_dsa` gem backends. The raw-byte extraction
  methods behind this (`Linzer::MLDSA::OpenSSLKey.unwrap_raw_public_key`/
  `unwrap_raw_private_key`) are available for advanced use, though not
  yet a stable public API.

- Fix Web Bot Auth's `keyid` being computed incorrectly for
  Ed25519/OKP keys: jwt-eddsa <= 0.9.0 computed the RFC 7638 JWK
  thumbprint over the wrong members, so the derived `keyid` didn't
  match what a spec-compliant verifier expects. Linzer now computes it
  independently via the new `Linzer::JWS::Key#jwk_thumbprint`.

- `Linzer::JWS::Key#jwk_thumbprint` now delegates to jwt-eddsa's own
  `key_digest` instead of a local RFC 7638 workaround, now that
  jwt-eddsa >= 1.0 computes it correctly for OKP keys. Linzer now
  requires jwt-eddsa >= 1.0 for JWS/EdDSA support and raises a clear
  error at `require "linzer/jws"` time on older versions.

- Fix `Signer.sign!`'s signature `label` defaulting to
  `"sig1"` too late — after `profile.apply(ctx)` already ran, breaking
  any profile (like Web Bot Auth's `Signature-Agent` header) that needs
  a real label at apply time. The default now applies before any
  profile runs.

- Fix `Signature-Agent` being sent as a bare, unquoted URL,
  which isn't valid per draft-meunier-web-bot-auth-architecture
  Appendix A.1.3. Now quoted as a proper RFC 8941 Structured Field
  string.

## [0.8.1.beta2] - 2026-08-14

- Add an OpenSSL-native ML-DSA backend, preferred by default over the
  `ml_dsa` gem whenever this build's OpenSSL actually supports it (all
  three FIPS 204 parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87). Pass
  `backend: :openssl` or `backend: :ml_dsa` to any
  `generate_ml_dsa_*_key`/`new_ml_dsa_*_key` method to select
  explicitly instead of relying on auto-selection; `key.backend`
  reports which one produced a given key.
  Pull request [#33](https://github.com/nomadium/linzer/pull/33).

- The `ml_dsa` gem is no longer a hard runtime dependency, it's an
  optional backend now, a real behavior change from beta1. To keep
  using it (e.g. on older OpenSSL builds, or explicitly via
  `backend: :ml_dsa`), add it to your own Gemfile and
  `require "linzer/ml_dsa/gem_key"` before use.

## [0.8.1.beta1] - 2026-08-08

- Add ML-DSA-44, ML-DSA-65, and ML-DSA-87 support following the C2SP
  post-quantum HTTP Message Signatures profile, including raw, DER, and PEM
  key loading and strict parameter-set binding.
  Pull request [#29](https://github.com/nomadium/linzer/pull/29)
  by [soatok](https://github.com/soatok).

- Due to the `ml_dsa` gemspec, the minimum Ruby version was bumped to 2.7.2.

## [0.8.0] - 2026-08-08

(Only one change since the last beta: the Faraday bug fix below. Everything
else shipped in earlier 0.8.0 betas.)

- Optimize signature parsing, serialization, and validation performance
  across signing and verifying flows, improving `sign!` throughput by
  473% and `verify!` by 136% by minimizing Starry usage in hot paths
  where possible.

- Add comprehensive benchmarking and profiling infrastructure across all
  supported algorithms.

- Make Rack an optional dependency.

- Add Web Bot Auth support, implementing the current IETF draft
  (draft-meunier-web-bot-auth-architecture-05).
  Includes recommended signature parameter defaults, nonce generation,
  and optional Signature-Agent header handling.

- Fix Faraday adapter deriving URI components from a re-encoded query
  string, which could differ from the URI faraday actually sent and fail
  verification at the origin. Affected `@target-uri`, `@request-target`
  and `@query`. The query is now encoded with the request's own
  `params_encoder`, so it tracks the URL faraday puts on the wire:

  - Spaces no longer always encode as `+`. Faraday honours the
    process-wide `Faraday::Utils.default_space_encoding`, which other
    gems may set (the `oauth2` gem sets it to `"%20"` on load), so a
    query value containing a space signed a URI the verifier could not
    reproduce.

  - A request with no query parameters no longer appends a stray `?`.

  - A `params_encoder` configured on the connection or request is now
    preserved, instead of being replaced with the default encoder.

  Pull request [#31](https://github.com/nomadium/linzer/pull/31)
  by [Aupajo](https://github.com/Aupajo).

## [0.8.0.beta2] - 2026-05-20

- Add Web Bot Auth support, implementing the current IETF draft
  (draft-meunier-web-bot-auth-architecture-05).
  Includes recommended signature parameter defaults, nonce generation,
  and optional Signature-Agent header handling.

## [0.8.0.beta1] - 2026-05-07

- Optimize signature parsing, serialization, and validation performance
  across signing and verifying flows, improving `sign!` throughput by
  473% and `verify!` by 136% by minimizing Starry usage in hot paths
  where possible.

- Add comprehensive benchmarking and profiling infrastructure across all
  supported algorithms.

- Make Rack an optional dependency.

## [0.7.9] - 2026-04-30

(No changes since the last beta release, this new stable release just
bundles all the features/changes introduced during 0.7.9 beta releases)

- Add support for http gem 6.x while maintaining compatibility with 5.x.
  Handles API differences introduced in 6.0.

- Improve README clarity and align it with current behavior and production
  usage.

- Enforce `expires` signature parameter validation in Verifier.

- Add Faraday middleware and adapters for HTTP message signatures.

- Add support for multiple signatures on a single HTTP message
  This fixes a bug on multi-signature header overwrite when calling sign!
  multiple times.

## [0.7.9.beta3] - 2026-04-27

- Enforce `expires` signature parameter validation in Verifier.

- Add Faraday middleware and adapters for HTTP message signatures.

## [0.7.9.beta2] - 2026-04-19

- Add support for http gem 6.x while maintaining compatibility with 5.x.
  Handles API differences introduced in 6.0.
- Improve README clarity and align it with current behavior and production usage.

## [0.7.9.beta1] - 2026-03-03

(Beta release to test gem release automation; no functional changes)

## [0.7.8] - 2026-03-03

- Security fix: HMAC signature verification now uses constant-time
  comparison to prevent timing attacks.

## [0.7.7] - 2025-07-08

(No changes since the last beta release, this new stable release just
bundles all the features/changes introduced during 0.7.7.beta1 release)

- Introduce generic adapters for typical requests and responses.
  This allows adapter classes to stop inheriting functionality from totally
  unrelated implementations by relying on a saner hierarchy class.

## [0.7.7.beta1] - 2025-07-07

- Introduce generic adapters for typical requests and responses.
  This allows adapter classes to stop inheriting functionality from totally
  unrelated implementations by relying on a saner hierarchy class. 

## [0.7.6] - 2025-07-03

- Fix a bug in the `Linzer::Message::Adapter::HTTPGem::Response` class where
  the serialized id of fields like derived `@status` were not recognized.
  This issue caused signature creation and verification to fail for `HTTP::Response`
  instances. (Issue [#16](https://github.com/nomadium/linzer/issues/16))

## [0.7.5] - 2025-06-30

- No changes since 0.7.4.
  0.7.4 was released by mistake from my laptop instead of from Github Actions
  as expected.

## [0.7.4] - 2025-06-30

- Add validation routines on key instances before performing
  signing and verifying operations. This will catch obvious errors
  like trying to sign a request with a public key.

- Fix bug with incorrect signature generation and verification on
  messages with HTTP field identifiers including parameters. Those
  fields were not serialized correctly and messages were being signed
  with incorrect signature base.

## [0.7.3] - 2025-06-01

- Fix broken retrieval of header names from Rack responses.
  Previously, this caused signatures attached to Rack response instances
  to use incorrect header names, making them unverifiable.

- Add Linzer.signature_base method.

- Add initial support for JWS algorithms. See Linzer::JWS module for more details.
  In this initial preview, only EdDSA algorithm (Ed25519) is supported).

- Add a simple integration test to verify signatures on HTTP responses.

## [0.7.2] - 2025-05-21

- Add a few integration tests against CloudFlare test server.

- Fix bug when accessing headers in http adapter classes.
  Pull request [#14](https://github.com/nomadium/linzer/pull/14)
  by [oneiros](https://github.com/oneiros).

## [0.7.1] - 2025-05-18

- Introduce specific exception classes for message signing errors
  and signature verification exceptions (i.e. Linzer::SigningError
  and Linzer::VerifyError)

- Fix bug in Linzer::HTTP client that prevented it from working with https URLs.

## [0.7.0] - 2025-05-17

(No changes since the last beta release, this new stable release just
bundles all the features/changes introduced during 0.7.0 beta releases) 

- Introduce Rack::Auth::Signature middleware.

- Refactor and improve Rack::Auth::Signature code organization.

- Do not expose secret material on HMAC SHA-256 key when #inspect method is used.

- Update Rack::Auth::Signature configuration file options.

- Validate and test Rack::Auth::Signature with example Rails and Sinatra apps.

- Refactor to improve Linzer APIs and streamline its usage along with different
  HTTP libraries. (Issues [#6](https://github.com/nomadium/linzer/issues/6) and
  [#11](https://github.com/nomadium/linzer/issues/11))

- Provide integration with http.rb gem to allow signing outgoing HTTP requests.

- Add simple HTTP client module.

## [0.7.0.beta4] - 2025-05-17

- Provide integration with http.rb gem to allow signing outgoing HTTP requests.
- Add simple HTTP client module.

## [0.7.0.beta3] - 2025-05-06 (aka the ["MiniDebConf Hamburg 2025"](https://wiki.debian.org/DebianEvents/de/2025/MiniDebConfHamburg) release)

- Refactor to improve Linzer APIs and streamline its usage along with different
  HTTP libraries.

## [0.7.0.beta2] - 2025-04-13

- Refactor and improve Rack::Auth::Signature code organization.
- Do not expose secret material on HMAC SHA-256 key when #inspect method is used.
- Update Rack::Auth::Signature configuration file options.
- Validate and test Rack::Auth::Signature with example Rails and Sinatra apps.

## [0.7.0.beta1] - 2025-04-12

- Introduce Rack::Auth::Signature middleware.

## [0.6.5] - 2025-04-09

- Add support for RSA (RSASSA-PKCS1-V1_5) and improve RSASSA-PSS handling.
  Pull request [#10](https://github.com/nomadium/linzer/pull/10)
  by [oneiros](https://github.com/oneiros).

## [0.6.4] - 2025-04-04

- Allow validating the `created` parameter to mitigate the
  risk of replay attacks.
  Pull request [#8](https://github.com/nomadium/linzer/pull/8)
  by [oneiros](https://github.com/oneiros).

## [0.6.3] - 2025-03-29

- Parse signature structured fields values as ASCII string.

## [0.6.2] - 2024-12-10

- Remove dependency on ed25519 gem. Pull request
  [#5](https://github.com/nomadium/linzer/pull/5) by
  [oneiros](https://github.com/oneiros).

- Run unit tests against Ruby 3.4.

## [0.6.1] - 2024-12-02

- Add more validation checks on HTTP field component identifiers and parameters.

- Relax rack version requirements. Pull request
  [#4](https://github.com/nomadium/linzer/pull/4) by
  [oneiros](https://github.com/oneiros).

- Update uri dependency to the latest version. Pull request
  [#3](https://github.com/nomadium/linzer/pull/3) by
  [oneiros](https://github.com/oneiros).

## [0.6.0] - 2024-04-06

- Support parameters on HTTP field component identifiers.

- Add a work-around for failed unit-tests in ruby HEAD CI jobs.

- Set up simplecov and improve unit-tests coverage.

## [0.5.2] - 2024-04-02

- Make all unit tests pass on Ruby 3.0:
  * Set minimum required version on openssl and uri gems.
- Small refactor on ECDSA module.

## [0.5.1] - 2024-04-01

- Add support for additional derived components:
  @target-uri, @scheme, @request-target, @query and @query-param.

## [0.5.0] - 2024-03-30

- Build Linzer::Message instances from Rack request and response objects
  instead of unspecified/ad-hoc hashes with HTTP request and
  response parameters.

- Update README examples.

## [0.4.1] - 2024-03-25

- Fix one-off error on ECDSA P-256 and P-384 curve signature generation.
  In some cases, an invalid signature of 63 or 95 bytes could be generated.

## [0.4.0] - 2024-03-16

- Add support for capitalized HTTP header names.

## [0.3.2] - 2024-03-16

- Force signature component name strings to be encoded as ASCII.
  Otherwise in some scenarios, this could to signature verification errors
  for valid signatures.

## [0.3.1] - 2024-03-02

- Fix incorrect signing and verifying for ECDSA P-256 and P-384 curves.

## [0.3.0] - 2024-02-28

- Add support for the following algorithms: Ed25519, HMAC-SHA256 and
  ECDSA (P-256 and P-384 curves).

## [0.2.0] - 2024-02-23

- Add signature signing functionality. RSASSA-PSS using SHA-512 is still the only
  supported algorithm.

## [0.1.0] - 2024-02-18

- Initial release
- It barely passes unit tests to verify signatures with RSASSA-PSS using SHA-512.
