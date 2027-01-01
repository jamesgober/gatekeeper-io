<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>gatekeeper-io</code> will be documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html/">Semantic Versioning</a>.
</p>

---

## [Unreleased]

---

## [0.12.0] - 2027-01-01

### Before you update

- **Requires web-net 0.17** with the `web-net` feature. Mark the routes that
  check a password `.work(WorkClass::Io)`. `web_app()` sizes the Io pool for
  the hash cap; if you set the pool yourself, give it more threads than
  `auth().hash_cap().threads()`, or the app is refused when it is built.
- **A sign-in can be Busy.** `LoginFailure::Busy` comes when too many
  password checks run at once. Answer `503` with
  `LoginFailed::retry_after()` as `Retry-After` and `message()`, and keep
  what was typed. A `match` on `LoginFailure` needs the new arm.
- **New accounts and new passwords can be Busy too.** `create_account`
  and `change_password` give `AuthError::Busy` when no place frees up in
  time. Answer it like a Busy sign-in: ask to try again in a moment and
  keep what was typed.

### Added

- `GatekeeperBuilder::hash_cap`, as auth-gate 0.6.3's `HashCap`.
- `LoginFailed::retry_after()`; `message()` says to try again for `Busy`.
- With web-net, a request that carries a known-browser cookie signed by
  this gate has a place kept for its account in web-net's work pools.
- With web-net, the gate tells web-net how many Io threads the hash cap
  needs. An app whose Io pool is smaller is refused when it is built, with
  a line that names the size to set.
- `HashCap` and `BUSY_MESSAGE` are re-exported.

### Changed

- Requires auth-gate 0.6.3.
- A sign-in turned away as `Busy` is not written to the audit log: nothing
  was checked, and a crowd must not fill the log.

See [`docs/release/v0.12.0.md`](./docs/release/v0.12.0.md).

---

## [0.11.1] - 2026-12-30

### Changed

- Requires auth-gate 0.6.1: `confirm_password` gives each session 10 wrong
  tries in its life, a right passkey proof gives its place back, a mistyped
  recovery code leaves the prompt open, and `WrongCodes` comes at an
  account's third wrong code within an hour.
- `change_password` is audited as `auth.password.changed` also when the
  password changed but the sessions could not be ended. The call then
  returns `AuthError::SessionsLeft`: end them with `sign_out_everywhere`.

See [`docs/release/v0.11.1.md`](./docs/release/v0.11.1.md).

---

## [0.11.0] - 2026-12-30

Update if strangers can reach your login page.

### Before you update

- **The sign-in counts leave the identity store.** Each process now counts
  in memory on its own until you pass one shared `throttle_store`, and a
  restart forgets the counts.
- **With the default `PeerTrust::Unknown`, one account gets about 2,900
  checked guesses a day** from a single address. Say
  `peer_trust(PeerTrust::Real)` where `Visit`'s peer is the client's own
  address.
- **`SignalKind::AccountLocked` is no longer reported.** Watch
  `NameUnderPressure`, `SourcePaused` and `CodeStepLocked` instead.
- **Everyone signs in once first.** Right after the update no browser and no
  address is known yet. People who are signed in can get the known-browser
  cookie with `confirm_password`.

### Changed

- Requires auth-gate 0.6: sign-in limits in place of the account lock.
  A browser that signed in before and a passkey always get in. On a new
  browser you may have to wait while somebody is guessing.
  `GatekeeperBuilder::lockout_policy` is gone; `throttle_policy`,
  `throttle_store` and `peer_trust` take its place.
- `change_password(user, password, &visit)` returns the known-browser
  `Set-Cookie`: the browser that changed the password stays known, and
  every other one and every session ends. Call it only after a proof of
  identity, never from a bare session.
- A refused sign-in shows "That didn't work. If you're sure, wait a minute
  or use a browser you've signed in with before."
- With web-net, a request without a peer address counts as `0.0.0.0`, which
  the sign-in limits don't use; with `PeerTrust::Real` the gate reports
  `AddressesNotTrusted` once.

### Added

- `Gatekeeper::confirm_password(&cleared, &visit, password)`: a signed-in
  account types its password once and the browser becomes known, for
  people signed in from before the update. Audited as
  `auth.password.confirmed` (`AuditAction::PasswordConfirmed`).
- `SignedIn::known_browser`, the known-browser token for clients without
  cookies.
- `Gatekeeper::action_challenge` and `Gatekeeper::check_passkey`: a passkey
  as proof for one dangerous action by the signed-in account, bound to its
  session and the action text, with the person verified. Every check for a
  signed-in account is audited as `auth.factor.passkey.checked`; a guest is
  refused before that.
- `KNOWN_BROWSER_COOKIE` (`__Host-known`): set with the session cookie at
  every sign-in, for a year, and read at the next one. It gives the browser
  its own allowance under the sign-in limits, and opens no session. One
  browser holds one, for the last account that signed in on it.
- `Gatekeeper::forget_known_addresses`, for account deletion.
- Re-exported from auth-gate: `PeerTrust`, `ThrottlePolicy`,
  `ThrottleStore`, `ThrottleKey`, `ThrottleKind`, `Pool`, `Place`, `Take`,
  `MemoryThrottle`, `Assertion`, `Challenge`.

See [`docs/release/v0.11.0.md`](./docs/release/v0.11.0.md).

---

## [0.10.2] - 2026-12-30

### Changed

- Requires auth-gate 0.5.4: `check_totp` has its own count,
  `auth_gate::STEP_UP_CHECKS` checks per `auth_gate::STEP_UP_PERIOD`, right
  or wrong, and never locks the account. Failed sign-ins don't use it up,
  and a sign-in lock doesn't refuse it. Passkey sign-in no longer waits out
  a sign-in lock either.
- The `check_totp` docs say which checks are audited: every check for a
  signed-in account. A guest is refused before that.

See [`docs/release/v0.10.2.md`](./docs/release/v0.10.2.md).

---

## [0.10.1] - 2026-12-30

### Added

- `Gatekeeper::check_totp(&Cleared, &Visit, code)`: asks the signed-in
  account for a fresh authenticator code, for example before a dangerous
  action. Wrong codes count like wrong sign-ins (the same limit and lock),
  a code works once, recovery codes are not accepted, and every refusal
  shows the same message. Each check is audited as
  `auth.factor.totp.checked`. A right code also clears the failure count
  that sign-ins share. The answer is good for the one request: run the
  action it guards there, and ask again for the next one.
- `LoginFailure::NotSignedIn` and `AuditAction::TotpChecked`.
- Requires auth-gate 0.5.3.

See [`docs/release/v0.10.1.md`](./docs/release/v0.10.1.md).

---

## [0.10.0] - 2026-12-10

### Changed

- On web-net 0.16 (serve-net 0.12). Nothing in the gatekeeper's own API
  changes; csrf-sec stays on 1.0.0-rc.1.

See [`docs/release/v0.10.0.md`](./docs/release/v0.10.0.md).

---

## [0.9.0] - 2026-12-09

### Changed

- On csrf-sec 1.0.0-rc.1 and web-net 0.15. Nothing in the gatekeeper's own API
  changes, but `Gatekeeper::csrf()` now returns the csrf-sec 1.0 `Csrf`, so code
  that names csrf-sec types directly needs `csrf-sec = "1.0.0-rc.1"` as well.

See [`docs/release/v0.9.0.md`](./docs/release/v0.9.0.md).

---

## [0.8.0] - 2026-12-06

### Changed

- On csrf-sec 0.11 and web-net 0.14.
- The site's origin is required: `GatekeeperBuilder::build` fails with
  `AuthError::InvalidInput` without `.origin("https://your.site")`, or with a
  value that is not an origin.
- The login form's CSRF token is bound to the pre-session cookie alone, the
  same binding web-net checks for a guest. Sign-in through web-net was
  refused before, unless the login route was exempt from web-net's check.
- `Gatekeeper` is `Clone`: clones are cheap and are the same gatekeeper. Give
  one to web-net and keep one for the sign-in handlers.
- CSRF refusals report `SignalKind::CsrfForged` (a bad signature, a
  cross-site request) or `SignalKind::CsrfStale` (an old tab) where the
  reason says so; `CsrfRejected` covers the rest. Requires auth-gate 0.5.2.

### Added

- `Gatekeeper::web_app()` (feature `web-net`): a web-net app with the
  gatekeeper as its gate and its CSRF engine, in one call.
- `Gatekeeper::csrf()`: the CSRF engine, for an app that wires web-net
  itself.
- An end-to-end test through web-net's `App`: the login form, the sign-in
  post, a signed-in form, and sign-out.

### Migrating from 0.7

- Add `.origin("https://your.site")` to the builder.
- With web-net, start the app with `gk.web_app()` instead of
  `App::with_gate(..)` plus a second `Csrf`, and drop any `csrf_exempt` on the
  login route.
- Login forms rendered before the upgrade fail once (their token was bound
  differently); the visitor reloads the form. Sessions are not affected.

See [`docs/release/v0.8.0.md`](./docs/release/v0.8.0.md).

---

## [0.7.0] - 2026-11-25

### Changed

- The `web-net` feature is on web-net 0.11 (serve-net 0.9, HTTP/2).
- Requires auth-gate 0.5.1, which builds against crypt-io 1.6 and later
  (auth-gate 0.5.0 could not build a gate with it).
- When the account or session stores cannot answer, `web::denial` now gives
  web-net's retryable 503 (`Denial::unavailable`) instead of a 403.
- README and API reference reorganised; the API reference has a contents list.

### Migrating from 0.6

- Services using the `web-net` feature move to web-net 0.11 with it. The gate
  API itself did not change.
- Error pages keyed on `gate.unavailable` now see a 503 with
  `DenialKind::Unavailable`, not a 403.
- No session or store changes: existing sessions stay valid.

See [`docs/release/v0.7.0.md`](./docs/release/v0.7.0.md).

---

## [0.6.0] - 2026-11-11

### Changed

- On auth-gate 0.5 and access-gate 0.5.

### Migrating from 0.5

- **Every existing session ends once** after the upgrade: the schema
  fingerprint now covers role grants, so 0.5 payloads no longer match.
- From now on, editing what a role grants ends live sessions that carried
  the old grant (at their next request), instead of letting them keep it
  until they expire.
- Store adapters follow auth-gate 0.5: `account_by_identifier` is required,
  and `use_once` takes `now`.

See [`docs/release/v0.6.0.md`](./docs/release/v0.6.0.md).

---

## [0.5.0] - 2026-11-11

Hardening fixes; on auth-gate 0.4 and
access-gate 0.4.

### Fixed

- Session payloads carry the schema fingerprint (payload version 2). A
  session written under another permission list is never read: it ends and
  its cookie is cleared, instead of holding whatever sits at its old bit
  positions (high).
- A stage carries the gatekeeper that issued it; another gatekeeper in the
  same process refuses it (`RefusalKind::ForeignStage`, 403, with a signal).
- The default audit log is a bounded ring (`RingSink`,
  `MEMORY_AUDIT_RECORDS` = 10,000) that counts what it drops.
- Factor and session changes are audited when made through the gatekeeper
  (`enroll_totp`, `confirm_totp`, `remove_totp`, `new_recovery_codes`,
  `register_passkey`, `remove_passkey`, `sign_out_everywhere`); failed
  sign-ins record the source network.
- The audit key is derived from the master secret under its own label, and
  keys are held in `Zeroizing`.
- The bearer scheme name is matched case-insensitively.
- Several `Cookie` field lines (HTTP/2 and HTTP/3 crumbs) are read as one
  header through `Visit::cookie_lines`; only a cookie name that appears
  twice is refused. `Visit::duplicate_cookie_fields`, which refused every
  request with more than one line, is gone, and `web::visit` takes the
  lines.

### Changed

- cookie-net 0.8 (was 0.7).
- `check` reads the clock only when the rule or the subject's standing
  needs it, and the guest pre-session value is held inline.
- `__encode_payload` and `__decode_payload` (fuzzing hooks) take the
  fingerprint.

### Migrating from 0.4

- **Every existing session ends once** after the upgrade: payload version 2
  carries the schema fingerprint, and older payloads are refused (the
  request becomes a guest and the cookie is cleared). Users sign in again.
- **Store adapters** move to auth-gate 0.4 and implement its three new
  `IdentityStore` methods (`record_unknown_failure`, `lock_until`, and
  preferably `account_by_identifier`); see auth-gate's changelog.
- From then on, any change to the permission or attribute list (order
  included) ends live sessions the same way, by design.
- Call the gatekeeper's `enroll_totp`, `confirm_totp`, `remove_totp`,
  `new_recovery_codes`, `register_passkey`, `remove_passkey`, and
  `sign_out_everywhere` (they take an `Actor`) instead of the same calls on
  `auth()`, so the changes are audited.
- `RefusalKind` has a new variant, `ForeignStage`.

See [`docs/release/v0.5.0.md`](./docs/release/v0.5.0.md).

---

## [0.4.1] - 2026-11-09

### Fixed

- A request with a dead session cookie on a route that refused it got the
  clearing `Set-Cookie` twice: once from the identity and again on the
  authorization refusal. Authorization refusals (`check`, `authorize`,
  `authorize_on`) no longer carry a cookie; only authentication refusals
  (a ban) do. Found in end-to-end testing.

See [`docs/release/v0.4.1.md`](./docs/release/v0.4.1.md).

---

## [0.4.0] - 2026-11-09

The `web-net` feature moves to web-net 0.7.

### Changed

- `web-net` now depends on web-net 0.7 (was 0.3). Breaking for users of the
  feature: web-net's `Denial` is `Clone` only.
- `web::denial` attaches the refusal's `Set-Cookie` (a cleared session
  cookie) to the denial with `Denial::with_cookie`.

### Added

- `web_net::Identity::set_cookie` for `Identified`: web-net writes the
  cleared session cookie on the reply.

See [`docs/release/v0.4.0.md`](./docs/release/v0.4.0.md).

---

## [0.3.0] - 2026-11-08

Hardening: property tests for every invariant, fuzz targets for every parser, and benchmarks with measured numbers.

See [`docs/release/v0.3.0.md`](./docs/release/v0.3.0.md).

---

## [0.2.0] - 2026-11-08

Design lock: the public API settled with the neighbouring server and router crates, documented item by item, with examples.

See [`docs/release/v0.2.0.md`](./docs/release/v0.2.0.md).

---

## [0.1.0] - 2026-11-08

First working core: the types, the main path, and the in-memory stores, with unit and integration tests. For gatekeeper-io this includes the end-to-end sign-in scenario: sign in and out, forged and expired tokens refused, CSRF on login and logout.

See [`docs/release/v0.1.0.md`](./docs/release/v0.1.0.md).

