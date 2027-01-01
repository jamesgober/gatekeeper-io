<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>gatekeeper-io</b>
    <br>
    <sub>
        <sup>THE GATES, IN ONE PACKAGE</sup>
    </sub>
</h1>

<p align="center">
    <a href="https://crates.io/crates/gatekeeper-io"><img src="https://img.shields.io/crates/v/gatekeeper-io.svg" alt="Crates.io"></a>
    <a href="https://crates.io/crates/gatekeeper-io" alt="Download"><img alt="Crates.io Downloads" src="https://img.shields.io/crates/d/gatekeeper-io?color=%230099ff"></a>
    <a href="https://docs.rs/gatekeeper-io"><img src="https://docs.rs/gatekeeper-io/badge.svg" alt="Documentation"></a>
    <a href="https://github.com/jamesgober/gatekeeper-io/actions"><img alt="GitHub CI" src="https://github.com/jamesgober/gatekeeper-io/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.85%2B-blue"></a>
    <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License"></a>
</p>

<p align="center">
    <b>Authentication and authorization for Rust services, in one package.</b>
    <br>
    <i>Skipping a gate does not compile.</i>
</p>

<br>

<p>
    <strong>gatekeeper-io</strong> joins the two gates a service needs: <strong>authentication</strong> on every request (auth-gate) and <strong>authorization</strong> in the router after the route match (access-gate). Around them it adds sign-in and sign-out with CSRF on both forms (csrf-sec), the session cookie (cookie-net), standing changes such as bans and suspensions, a tamper-evident audit chain (audit-trail), and keys derived from one master secret held in key-vault.
</p>

<p>
    A request carries a stage value. <code>Inspected</code> comes from the request pipeline, <code>Identified</code> only from authentication, and <code>Cleared</code> only from authorization. Handlers take <code>Cleared</code>, so a handler cannot run before both gates have. A <code>Cleared</code> says the request passed a rule of this gatekeeper, not which one, so each handler stays next to its route's rule.
</p>

<p>
    Every request reads memory only: the session record carries the permission set, the tenant, and the attributes rules compare, and they are tied to a fingerprint of the schema, so a schema or role change can never hand an old session someone else's permissions. Accounts and sessions live behind store traits, with in-memory stores included for tests and local work.
</p>

---

## Features

### **The gates**
- **Stage types** - `Inspected`, `Identified`, and `Cleared` have no public constructor past the first, so a gate cannot be skipped.
- **One rule per route** - roles compile to permission bit sets at boot; a decision is a few word operations.
- **Object checks** - ownership, tenancy, and attribute conditions on the resource the handler loaded.

### **Sign-in**
- **Passwords, codes, passkeys** - Argon2id, TOTP and recovery codes, and WebAuthn, through auth-gate.
- **CSRF on both forms** - the login form is bound to a pre-session cookie, signed-in forms to the session.
- **Uniform failures** - the same message and the same work whether or not an account exists.
- **A passkey before a dangerous action** - `action_challenge` and `check_passkey` ask Windows Hello, Touch ID or a phone instead of a typed code, bound to the session and the action.
- **Limits that never lock** - wrong passwords are limited by address and name, and a name under guessing is rationed, never locked. A browser that signed in before (the `__Host-known` cookie) and a passkey always get in. On a new browser you may have to wait while somebody is guessing. An address the account signed in from has an allowance of its own.

### **Operations**
- **Audit** - sign-ins, failures, bans, role and factor changes go into a keyed hash chain.
- **Signals** - every refusal and suspicious token is reported to the security bridge.
- **web-net** - with the `web-net` feature the gatekeeper is a `web_net::Gate`.

### **Reliability & Safety**
- **Zero Unsafe Code** - `#![forbid(unsafe_code)]`.
- **Fail closed** - a store that cannot answer makes the request a guest, and a sign-in fails.
- **Tested** - unit, integration, property, and doc tests, plus fuzz targets for every parser.

---

<br>

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
gatekeeper-io = "0.11"

# With web-net:
gatekeeper-io = { version = "0.11", features = ["web-net"] }
```

**Feature Recommendations**:
- **Minimal**: no features; call `authenticate` and `authorize` from your own server.
- **web-net sites**: `web-net`.
- **Windows without NASM**: `prebuilt-nasm` (crypt-io's code and signature checks use AWS-LC).

---

<br>

## Quick Start

```rust
use gatekeeper_io::*;

// Boot
let schema = Schema::builder("web")
    .permissions(&["post.read", "post.write"])
    .role("member", &["post.read"])
    .role("author", &["post.write"]).inherits("member")
    .build()?;
let write = Rule::signed_in().needs(&schema, &["post.write"])?;
let gk = Gatekeeper::builder(schema, keys_from_vault(&vault, master)?)?
    .identities(identity_store)
    .sessions(session_store)
    .signals(security_bridge)
    .peer_trust(PeerTrust::Real)    // only if `peer` below is the client's own address
    .origin("https://example.com")
    .build()?;

// Every request, on the core
let visit = Visit::new(peer).cookie_header(cookie).user_agent(agent);
let identified = gk.authenticate(Inspected::new(), &visit)?;   // banned: 403 here

// In the router, after the route match
let cleared = gk.authorize(identified, &write)?;               // 401 or 403 here
handler(cleared);
```

### **Sign-in and sign-out, with CSRF**

```rust
// GET /login (rule: guests only)
let form = gk.login_form(&cleared, &visit)?;     // token for the hidden field, plus a pre-session cookie
// POST /login
match gk.login(&cleared, &visit, LoginForm { identifier, password, csrf }) {
    Login::SignedIn(s) => { /* 303, with every s.set_cookies() */ }
    Login::SecondFactor(p) => { /* code form carrying p.challenge() */ }
    Login::Failed(f) if f.reason() == LoginFailure::Busy => {
        /* 503, Retry-After from f.retry_after(), f.message(); keep what was typed */
    }
    Login::Failed(f) => { /* the form again with f.message() */ }
}
// POST /logout (rule: signed in)
let out = gk.logout(cleared, &visit, csrf)?;      // 303, with out.set_cookie()
```

Password checks are slow on purpose, so only a few run at once (auth-gate's `HashCap`: a quarter of the cores, from 2 to 8) and the rest wait in line: up to four seconds for a browser that signed in before, which goes first, and up to one second for everybody else. When there's no room, `login` gives `LoginFailure::Busy` before anything is looked up, and `retry_after()` says how long to wait: 2 to 3 seconds, a little random. A page that tries again by itself after that pause gets in once the crowd thins. Set the cap with `hash_cap` on the builder; on threads that must not wait, such as an async runtime's, use `HashCap::blocking()`.

Every sign-in also sets `__Host-known`, the known-browser cookie: under the sign-in limits that browser gets straight in while somebody guesses at the account. A browser holds one, for the last account that signed in on it. It names the account and stays for a year, after sign-out too, so treat it as personal data like the known addresses.

```rust
// POST /password (after the old password, or from a reset email's link; never a bare session)
if let Some(cookie) = gk.change_password(user, new_password, &visit)? {
    /* send it: this browser stays known, every other one and every session ends */
}
// People signed in from before 0.11 have no known-browser cookie yet:
// ask for the password once (rule: signed in).
if let Ok(Some(cookie)) = gk.confirm_password(&cleared, &visit, password) { /* send it */ }
```

### **With web-net**

Enable the `web-net` feature (web-net 0.17) and the `Gatekeeper` is a `web_net::Gate`: routes declare `.allow(rule)` with an access-gate `Rule`, and web-net calls authentication once per request and authorization per route. A cleared session cookie rides on the reply exactly once: through `Identity::set_cookie` for a visitor whose token died, or on the denial when authentication itself refuses (a ban). Authorization denials never repeat it.

`gk.web_app()` starts a web-net app with the gatekeeper as its gate and its CSRF engine as the app's, so both layers check a form's token with one key and one binding. Keep a clone of the gatekeeper for the sign-in handlers (clones are cheap and share everything):

```rust,ignore
let app = gk.web_app()
    .sign_in("/login")
    .route(get("/login", login_page).allow(Rule::guest_only()))
    .route(post("/login", sign_in).allow(Rule::guest_only()).work(WorkClass::Io))
    .route(post("/logout", sign_out).allow(Rule::signed_in()))
    .build()?;
```

Mark every route that checks a password `.work(WorkClass::Io)`: sign-in, typing the password again, changing it, and making an account. There the check waits off the threads that answer everything else. `web_app()` sizes the app's Io pool for it: the threads the hash cap may hold plus web-net's 16 for your other Io routes. A browser that signed in before has a place kept for it in that pool, and its address still counts, so one client with many such cookies gets no more than its share. If you set the Io pool yourself, give it more threads than `gk.auth().hash_cap().threads()`; a smaller one is refused when the app is built, with a line that names the size.

To bring your own CSRF engine instead, use `App::with_gate(gk.clone()).csrf_engine(your_csrf)`. `tests/web_app.rs` runs a whole sign-in through web-net this way: the login form, the sign-in post, a signed-in form, and sign-out. `tests/cap_and_pool.rs` floods the sign-in route from made-up addresses on one and two cores, while another Io route keeps answering and a browser that signed in before still gets in.

### **Where the data comes from**

| Question | Answer |
|---|---|
| what (permissions, roles, attributes) | the service's `Schema`, compiled at boot |
| where (accounts, sessions) | the adapters behind `IdentityStore` and `SessionStore` |
| keys (session MAC, CSRF, pepper, audit) | derived from one master secret in key-vault |
| profile fields rules need | the service's `AttributeSource`, read at sign-in only |

---

## **Status: pre-release**

**Current Version:** `0.12.0` - on web-net 0.17, csrf-sec 1.0, auth-gate 0.6, and access-gate 0.5.

**What's complete**:
- **Both gates** - authentication on every request, authorization per route and per resource.
- **Sign-in and sign-out** - passwords, TOTP, recovery codes, passkeys, CSRF on both forms.
- **Schema-bound sessions** - a schema or role change ends old sessions instead of remapping them.
- **Audit and signals** - bounded in-memory audit by default, keyed hash chain, signals for every refusal.

**What's planned**:
- The schema as configuration (the same compile step as code).
- A one-call login page and submit.
- Role changes that refresh live sessions instead of ending them.

**Note on API stability**: the API may still change in 0.x minor releases, each with a migration note in the changelog.

---

## **Documentation & Resources**

### **Documentation**
- **[API Reference](docs/API.md)** - every public item
- **[Performance](docs/PERFORMANCE.md)** - measured costs
- **[Changelog](CHANGELOG.md)** - every release, with migration notes

### **External Resources**
- **[API Documentation](https://docs.rs/gatekeeper-io)** - rustdoc on docs.rs
- **[Crate Registry](https://crates.io/crates/gatekeeper-io)** - crates.io
- **[Examples](examples/)** - `sign_in.rs` walks a whole sign-in, request by request

### **Common Use Cases**
- **A site with accounts**: `Gatekeeper` with your store adapters, `web-net` feature.
- **An API with bearer tokens**: `Locator::Bearer`.
- **Several services in one process**: one gatekeeper each; a stage from one is refused by another.

---

### **Troubleshooting**

<details>
  <summary><b>Everyone was signed out after an upgrade?</b></summary>
    <p>Sessions carry a fingerprint of the schema. A change to the permission list, the attributes, or what a role grants ends old sessions once, by design. The changelog says when an upgrade does it too.</p>
</details>

<details>
  <summary><b>The build fails on Windows in aws-lc-sys?</b></summary>
    <p>Set <code>AWS_LC_SYS_PREBUILT_NASM=1</code>, or enable the <code>prebuilt-nasm</code> feature.</p>
</details>

<details>
  <summary><b>The session cookie name is refused at build?</b></summary>
    <p>It must start with <code>__Host-</code>, so a sibling subdomain cannot plant one.</p>
</details>

<details>
  <summary><b>Sign-in limits behind a proxy?</b></summary>
    <p>Say <code>.peer_trust(PeerTrust::Real)</code> only when <code>Visit</code>'s peer is the client's own address. With <code>PeerTrust::Unknown</code> there's only one bucket, so one stranger takes every place from an owner on a new browser. The gate reports <code>SignalKind::AddressesNotTrusted</code> once at build, and once more if a request comes with no usable address (with web-net, a request without a peer counts as <code>0.0.0.0</code>, which is not used). More than one node: <code>.throttle_store(shared)</code>.</p>
</details>

---

### **Version Compatibility**
- **Rust**: 1.85+ (edition 2024)
- **API Stability**: pre-1.0; breaking changes come in 0.x minor releases with migration notes
- **Feature Flags**: `web-net` and `prebuilt-nasm` are independent

### **Development Setup**
```bash
git clone https://github.com/jamesgober/gatekeeper-io.git
cd gatekeeper-io
cargo test --all-features
cargo bench
cargo clippy --all-targets --all-features -- -D warnings
```

## **Contributing**

See [`dev/DIRECTIVES.md`](dev/DIRECTIVES.md) for the engineering standards and the definition of done.

<hr>

<div id="license">
    <h2>License</h2>
    <p><b>gatekeeper-io</b> is dual-licensed under either of:</p>
    <ul>
        <li><b>Apache License, Version 2.0</b>: see <a href="./LICENSE-APACHE" title="Apache-2.0 License">LICENSE-APACHE</a> or <a href="http://www.apache.org/licenses/LICENSE-2.0" title="Apache-2.0 License" target="_blank">apache.org/licenses/LICENSE-2.0</a></li>
        <li><b>MIT License</b>: see <a href="./LICENSE-MIT" title="MIT License">LICENSE-MIT</a> or <a href="https://opensource.org/licenses/MIT" title="MIT License" target="_blank">opensource.org/licenses/MIT</a></li>
    </ul>
    <p>at your option.</p>
    <h3>Contribution</h3>
    <p>Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in <b>gatekeeper-io</b> by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.</p>
</div>

<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>JAMES GOBER.</strong></sup>
</div>
