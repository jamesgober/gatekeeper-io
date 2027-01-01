//! The gatekeeper: both gates, sign-in and sign-out, CSRF, audit.

use core::{fmt, time::Duration};
use std::sync::Arc;

use access_gate::{Attrs, Resource, Rule, Schema, authorize_with};
use audit_trail::Outcome;
use auth_gate::{
    Actor, Assertion, AuthError, AuthGate, AuthGateBuilder, Authentication, Challenge, Clock,
    DeviceToken, EndReason, FailureReason, GateKeys, HashCap, IdentityStore, MemorySignals,
    PasswordPolicy, PeerTrust, Presented, Refusal as AuthRefusal, RelyingParty, SessionId,
    SessionPolicy, SessionStore, SessionToken, SignIn, Signal, SignalKind, SignalSink, Standing,
    StoreError, SystemClock, ThrottlePolicy, ThrottleStore, UserId, Verified,
};
use cookie_net::SetCookie;
use crypt_io::Zeroizing;
use csrf_sec::{Binding, Csrf, OsRandom, Reason, RequestFacts};

use crate::{
    audit::{AuditAction, AuditEvent, AuditLog, ChainAudit},
    refusal::{Refusal, RefusalKind},
    stage::{Cleared, Identified, Identity, Inspected},
    subject,
    visit::{Located, Locator, Visit},
};

/// The cookie that binds a guest's login-form CSRF token. It holds 32
/// random bytes and nothing is stored for it on the server, so a flood of
/// visitors cannot fill the session store.
pub const PRE_SESSION_COOKIE: &str = "__Host-pre";

/// The known-browser cookie: set at every sign-in for
/// [`auth_gate::DEVICE_TTL`], it gives the browser its own allowance at the
/// next sign-in to the same account, so a stranger's wrong passwords never
/// hold it out. It opens no session, and survives sign-out.
pub const KNOWN_BROWSER_COOKIE: &str = "__Host-known";

/// Authentication at the core, for every request.
pub trait Authenticator: Send + Sync {
    /// Turn an inspected request into an identified one, or refuse it
    /// (a banned account).
    ///
    /// # Errors
    ///
    /// A [`Refusal`] to send straight to the response pipeline.
    fn authenticate(&self, stage: Inspected, visit: &Visit<'_>) -> Result<Identified, Refusal>;
}

/// A starter authenticator: every request is a guest. Correct, just
/// minimal, for bringing a server up before sign-in exists; replaced by a
/// [`Gatekeeper`] in one line of wiring.
#[derive(Clone, Copy, Debug, Default)]
pub struct EveryoneGuest;

impl Authenticator for EveryoneGuest {
    fn authenticate(&self, _: Inspected, _: &Visit<'_>) -> Result<Identified, Refusal> {
        Ok(Identified::guest(None))
    }
}

/// Profile fields the service owns that rules need (`org_id`), loaded at
/// sign-in only.
pub trait AttributeSource: Send + Sync {
    /// Set the attributes of `user` that `schema` declares and this source
    /// owns.
    ///
    /// # Errors
    ///
    /// [`StoreError`]; the sign-in then fails closed.
    fn load(&self, user: UserId, schema: &Schema, attrs: &mut Attrs) -> Result<(), StoreError>;
}

/// The login form's fields.
#[derive(Clone, Copy)]
pub struct LoginForm<'a> {
    /// Email or user name.
    pub identifier: &'a str,
    /// The password.
    pub password: &'a str,
    /// The CSRF token from the form.
    pub csrf: &'a [u8],
}

impl fmt::Debug for LoginForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginForm(..)")
    }
}

/// The second-factor form's fields.
#[derive(Clone, Copy)]
pub struct CodeForm<'a> {
    /// The challenge from [`Login::SecondFactor`].
    pub challenge: &'a str,
    /// The TOTP code or a recovery code.
    pub code: &'a str,
    /// The CSRF token from the form.
    pub csrf: &'a [u8],
}

impl fmt::Debug for CodeForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeForm(..)")
    }
}

/// A passkey assertion, base64url-decoded by the caller.
#[derive(Clone, Copy, Debug)]
pub struct PasskeyForm<'a> {
    /// `rawId`.
    pub credential: &'a [u8],
    /// `clientDataJSON`.
    pub client_data_json: &'a [u8],
    /// `authenticatorData`.
    pub authenticator_data: &'a [u8],
    /// `signature`.
    pub signature: &'a [u8],
    /// The CSRF token from the page.
    pub csrf: &'a [u8],
}

/// A CSRF token for a form, and the cookie it is bound to when the visitor
/// is a guest.
#[derive(Clone, PartialEq, Eq)]
pub struct FormToken {
    token: String,
    set_cookie: Option<String>,
}

impl FormToken {
    /// The hidden field's value.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The `Set-Cookie` the page must carry (a new pre-session cookie).
    #[must_use]
    pub fn set_cookie(&self) -> Option<&str> {
        self.set_cookie.as_deref()
    }
}

impl fmt::Debug for FormToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FormToken(..)")
    }
}

/// The result of a sign-in step.
#[derive(Debug)]
pub enum Login {
    /// Signed in: answer `303 See Other` with these cookies, so the next
    /// request passes the gate signed in.
    SignedIn(SignedIn),
    /// The password was right; ask for the code, carrying this challenge.
    SecondFactor(SecondFactor),
    /// Refused: show the form again with [`LoginFailed::message`].
    Failed(LoginFailed),
}

/// A finished sign-in.
#[derive(Debug)]
pub struct SignedIn {
    user: UserId,
    token: SessionToken,
    known: DeviceToken,
    cookies: Vec<String>,
}

impl SignedIn {
    /// The account.
    #[must_use]
    pub const fn user(&self) -> UserId {
        self.user
    }

    /// The `Set-Cookie` values to send: the new session cookie, the
    /// known-browser cookie ([`KNOWN_BROWSER_COOKIE`]), and the pre-session
    /// cookie cleared.
    pub fn set_cookies(&self) -> impl Iterator<Item = &str> {
        self.cookies.iter().map(String::as_str)
    }

    /// The token itself, for API clients that use a bearer header.
    #[must_use]
    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    /// The known-browser token, for clients without cookies that keep it
    /// themselves and send it back as the [`KNOWN_BROWSER_COOKIE`] cookie.
    /// A browser holds one such cookie: signing in to a second account
    /// replaces the first account's.
    #[must_use]
    pub fn known_browser(&self) -> &str {
        self.known.as_str()
    }
}

/// A pending second factor.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondFactor {
    challenge: String,
}

impl SecondFactor {
    /// The hidden field for the code form.
    #[must_use]
    pub fn challenge(&self) -> &str {
        &self.challenge
    }
}

impl fmt::Debug for SecondFactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecondFactor(..)")
    }
}

/// Why a sign-in step failed (for logs and audit).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum LoginFailure {
    /// Already signed in.
    AlreadySignedIn,
    /// Not signed in (a fresh code is asked only of a signed-in account).
    NotSignedIn,
    /// The CSRF check failed.
    Csrf,
    /// The credentials were refused.
    Credentials(FailureReason),
    /// A store could not answer.
    Unavailable,
    /// Too many password checks at once (see [`HashCap`]): nothing was
    /// checked, not even the name. Answer `503` with
    /// [`retry_after`](LoginFailed::retry_after), and keep what was typed.
    Busy,
}

/// A refused sign-in step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LoginFailed {
    reason: LoginFailure,
    retry_after: Option<Duration>,
}

impl LoginFailed {
    const fn new(reason: LoginFailure) -> Self {
        Self {
            reason,
            retry_after: None,
        }
    }

    /// Why.
    #[must_use]
    pub const fn reason(&self) -> LoginFailure {
        self.reason
    }

    /// The text to show: the same for every reason, except
    /// [`LoginFailure::Busy`], which says to try again
    /// ([`auth_gate::BUSY_MESSAGE`]).
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self.reason {
            LoginFailure::Busy => auth_gate::BUSY_MESSAGE,
            _ => auth_gate::FAILURE_MESSAGE,
        }
    }

    /// For [`LoginFailure::Busy`]: how long to wait before trying again,
    /// 2 to 3 seconds and a little random, so the tries that were turned
    /// away together don't come back together. Send it as `Retry-After`
    /// (whole seconds, rounded up), and a page that tries again by itself
    /// waits this long. `None` for every other reason.
    #[must_use]
    pub const fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    /// The failure for an auth-gate refusal.
    fn of(f: &auth_gate::Failure) -> Self {
        match f.reason() {
            FailureReason::Unavailable => Self::new(LoginFailure::Unavailable),
            FailureReason::Busy => Self {
                reason: LoginFailure::Busy,
                retry_after: f.retry_after(),
            },
            r => Self::new(LoginFailure::Credentials(r)),
        }
    }
}

/// A finished sign-out: answer `303 See Other` with this cookie.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedOut {
    set_cookie: Option<String>,
}

impl SignedOut {
    /// The `Set-Cookie` that clears the session cookie.
    #[must_use]
    pub fn set_cookie(&self) -> Option<&str> {
        self.set_cookie.as_deref()
    }
}

/// Configures a [`Gatekeeper`]. Start with [`Gatekeeper::builder`].
#[must_use = "a builder does nothing until `build` is called"]
pub struct GatekeeperBuilder {
    schema: Schema,
    auth: AuthGateBuilder,
    csrf_key: Zeroizing<[u8; 32]>,
    audit_key: Zeroizing<[u8; 32]>,
    locator: Locator,
    origin: Option<String>,
    signals: Option<Arc<dyn SignalSink>>,
    clock: Option<Arc<dyn Clock>>,
    audit: Option<Arc<dyn AuditLog>>,
    attributes: Option<Arc<dyn AttributeSource>>,
}

impl GatekeeperBuilder {
    /// Where accounts live (an adapter, or [`auth_gate::MemoryIdentities`]).
    pub fn identities(mut self, store: Arc<dyn IdentityStore>) -> Self {
        self.auth = self.auth.identities(store);
        self
    }

    /// Where sessions live (an adapter, or [`auth_gate::MemorySessions`]).
    pub fn sessions(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.auth = self.auth.sessions(store);
        self
    }

    /// The security bridge every signal goes to.
    pub fn signals(mut self, sink: Arc<dyn SignalSink>) -> Self {
        self.signals = Some(sink);
        self
    }

    /// Where audit events go. Default: an audit-trail chain in memory.
    pub fn audit(mut self, log: Arc<dyn AuditLog>) -> Self {
        self.audit = Some(log);
        self
    }

    /// The service's own profile attributes.
    pub fn attributes(mut self, source: Arc<dyn AttributeSource>) -> Self {
        self.attributes = Some(source);
        self
    }

    /// The clock.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Where the credential is (from the profile). Default: the
    /// `__Host-sid` cookie.
    pub fn locator(mut self, locator: Locator) -> Self {
        self.locator = locator;
        self
    }

    /// The site's own origin (`https://example.com`), for the CSRF origin
    /// check. Required: building without one fails.
    pub fn origin(mut self, origin: &str) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// Password rules and cost.
    pub fn password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.auth = self.auth.password_policy(policy);
        self
    }

    /// Session lifetimes.
    pub fn session_policy(mut self, policy: SessionPolicy) -> Self {
        self.auth = self.auth.session_policy(policy);
        self
    }

    /// The sign-in limits, as [`AuthGateBuilder::throttle_policy`].
    pub fn throttle_policy(mut self, policy: ThrottlePolicy) -> Self {
        self.auth = self.auth.throttle_policy(policy);
        self
    }

    /// Where the sign-in limits are counted, as
    /// [`AuthGateBuilder::throttle_store`]. More than one node: one shared
    /// store.
    pub fn throttle_store(mut self, store: Arc<dyn ThrottleStore>) -> Self {
        self.auth = self.auth.throttle_store(store);
        self
    }

    /// How many password checks run at once, and how the rest wait, as
    /// [`AuthGateBuilder::hash_cap`]. The default, [`HashCap::default`],
    /// fits a sign-in route on web-net's Io pool, which
    /// `Gatekeeper::web_app` sizes for it (feature `web-net`).
    /// Signing in on threads that must not wait (an async runtime's, say):
    /// [`HashCap::blocking`].
    pub fn hash_cap(mut self, cap: HashCap) -> Self {
        self.auth = self.auth.hash_cap(cap);
        self
    }

    /// Whether [`Visit`]'s peer is the real client address, as
    /// [`AuthGateBuilder::peer_trust`]. Say [`PeerTrust::Real`] when the
    /// server reads the address from the connection with no proxy in front,
    /// or from a header that a proxy you run sets. The default,
    /// [`PeerTrust::Unknown`], leaves the limits by address off: with
    /// `PeerTrust::Unknown` there's only one bucket, so one stranger takes
    /// every place from an owner on a new browser.
    pub fn peer_trust(mut self, trust: PeerTrust) -> Self {
        self.auth = self.auth.peer_trust(trust);
        self
    }

    /// Build.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a session cookie name without the
    /// `__Host-` prefix; otherwise as [`AuthGateBuilder::build`].
    pub fn build(self) -> Result<Gatekeeper, AuthError> {
        if let Some(name) = self.locator.cookie_name() {
            if !name.starts_with("__Host-") || SetCookie::delete(name).is_err() {
                return Err(AuthError::InvalidInput(
                    "session cookie name needs the __Host- prefix",
                ));
            }
        }
        let clock = self.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let signals = self
            .signals
            .unwrap_or_else(|| Arc::new(MemorySignals::default()));
        let audit = self
            .audit
            .unwrap_or_else(|| Arc::new(ChainAudit::memory(*self.audit_key, clock.clone())));
        let origin = self.origin.as_deref().ok_or(AuthError::InvalidInput(
            "the site's origin is required (GatekeeperBuilder::origin)",
        ))?;
        let csrf = Csrf::new(*self.csrf_key, origin).map_err(|e| match e {
            csrf_sec::Error::InvalidOrigin | csrf_sec::Error::MissingOrigin => {
                AuthError::InvalidInput("the site's origin is not an origin (https://example.com)")
            }
            _ => AuthError::Crypto,
        })?;
        let mut id = [0u8; 8];
        mod_rand::tier3::fill_bytes(&mut id).map_err(|_| AuthError::Random)?;
        // Never 0: that marks stages no gatekeeper issued.
        let id = u64::from_le_bytes(id) | 1;
        let auth = self
            .auth
            .clock(clock.clone())
            .signals(signals.clone())
            .build()?;
        Ok(Gatekeeper {
            auth: Arc::new(auth),
            id,
            fingerprint: self.schema.fingerprint(),
            schema: Arc::new(self.schema),
            csrf: Arc::new(csrf),
            locator: self.locator,
            signals,
            clock,
            audit,
            attributes: self.attributes,
        })
    }
}

/// Both gates in one place: authentication on the core for every request,
/// authorization in the router after the route match, plus sign-in,
/// sign-out, CSRF for both, standing changes, and audit.
///
/// It owns no database: the service's [`Schema`] says what, store adapters
/// say where, key-vault supplies the master secret.
///
/// Cloning is cheap and every clone is the same gatekeeper (one key set, one
/// issuer id, the same stores): give one to the web framework and keep one
/// for the sign-in handlers.
#[derive(Clone)]
pub struct Gatekeeper {
    auth: Arc<AuthGate>,
    id: u64,
    fingerprint: u64,
    schema: Arc<Schema>,
    csrf: Arc<Csrf>,
    locator: Locator,
    signals: Arc<dyn SignalSink>,
    clock: Arc<dyn Clock>,
    audit: Arc<dyn AuditLog>,
    attributes: Option<Arc<dyn AttributeSource>>,
}

impl fmt::Debug for Gatekeeper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gatekeeper")
            .field("service", &self.schema.service())
            .field("locator", &self.locator)
            .finish_non_exhaustive()
    }
}

impl Gatekeeper {
    /// Start configuring a gatekeeper for the service `schema` describes,
    /// with keys derived from the master secret.
    ///
    /// # Errors
    ///
    /// [`AuthError::Crypto`] if key derivation fails.
    pub fn builder(schema: Schema, keys: GateKeys) -> Result<GatekeeperBuilder, AuthError> {
        let csrf_key = Zeroizing::new(keys.csrf_key());
        let audit_key = keys.audit_key();
        Ok(GatekeeperBuilder {
            schema,
            auth: AuthGate::builder(keys),
            csrf_key,
            audit_key,
            locator: Locator::default(),
            origin: None,
            signals: None,
            clock: None,
            audit: None,
            attributes: None,
        })
    }

    /// The authentication gate, for calls this type does not wrap
    /// (challenges, devices). Factor and session changes made through it
    /// are not audited: use this type's methods for those.
    #[must_use]
    pub fn auth(&self) -> &AuthGate {
        &self.auth
    }

    /// The compiled schema.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    fn signal(&self, kind: SignalKind, visit: &Visit<'_>, user: Option<UserId>) {
        self.signals.signal(&Signal {
            kind,
            confidence: 50,
            source: Some(visit.peer),
            user,
            session: None,
            at: self.clock.now(),
        });
    }

    fn clear_cookie(&self) -> Option<String> {
        let name = self.locator.cookie_name()?;
        SetCookie::delete(name).ok().map(|c| c.encode())
    }

    fn presented<'a>(&self, visit: &Visit<'a>) -> Presented<'a> {
        let known = match visit.cookie(KNOWN_BROWSER_COOKIE) {
            Located::Found(v) => Some(v),
            Located::Absent | Located::Ambiguous => None,
        };
        Presented::new()
            .peer(visit.peer)
            .user_agent(visit.user_agent)
            .token(self.locator.locate(visit))
            .device(known)
    }

    // ------------------------------------------------------- the two gates

    /// Authorize an identified request for `rule` (route check).
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: 401 when signing in would help, 403 otherwise.
    pub fn authorize(&self, stage: Identified, rule: &Rule) -> Result<Cleared, Refusal> {
        self.decide(stage, rule, None)
    }

    /// Authorize an identified request for `rule` on `resource` (object
    /// check: owner, tenant, attributes).
    ///
    /// # Errors
    ///
    /// As [`authorize`](Self::authorize).
    pub fn authorize_on(
        &self,
        stage: Identified,
        rule: &Rule,
        resource: &Resource,
    ) -> Result<Cleared, Refusal> {
        self.decide(stage, rule, Some(resource))
    }

    /// The decision alone, without producing a stage: for frameworks that
    /// keep their own proof that the check ran (web-net's handler context).
    ///
    /// An authorization refusal never carries a `Set-Cookie`: write the
    /// identity's [`Identified::set_cookie`] once, from authentication.
    ///
    /// # Errors
    ///
    /// As [`authorize`](Self::authorize).
    pub fn check(
        &self,
        stage: &Identified,
        rule: &Rule,
        resource: Option<&Resource>,
    ) -> Result<(), Refusal> {
        if stage.issuer != self.id && !stage.is_guest() {
            self.signals.signal(&Signal {
                kind: SignalKind::AccessDenied,
                confidence: 90,
                source: None,
                user: stage.user(),
                session: stage.identity().session(),
                at: self.clock.now(),
            });
            return Err(Refusal::new(RefusalKind::ForeignStage));
        }
        // The clock only when the decision depends on it.
        let timed = rule
            .conditions()
            .any(|c| matches!(c, access_gate::Condition::FreshFactor(_)))
            || stage.subject().is_some_and(|s| {
                matches!(
                    s.status(),
                    access_gate::Status::Suspended { until: Some(_) }
                )
            });
        let now = if timed {
            self.clock.now().as_millis()
        } else {
            0
        };
        authorize_with(self.schema.guests(), stage.subject(), rule, resource, now).map_err(|d| {
            self.signals.signal(&Signal {
                kind: SignalKind::AccessDenied,
                confidence: 50,
                source: None,
                user: stage.user(),
                session: stage.identity().session(),
                at: self.clock.now(),
            });
            // No cookie here: a cleared session cookie belongs to the
            // authentication step (`Identified::set_cookie`), which the
            // caller writes once. Repeating it would send it twice.
            Refusal::from_denial(d)
        })
    }

    fn decide(
        &self,
        stage: Identified,
        rule: &Rule,
        resource: Option<&Resource>,
    ) -> Result<Cleared, Refusal> {
        self.check(&stage, rule, resource)?;
        Ok(Cleared { inner: stage })
    }

    // ------------------------------------------------------------- CSRF

    fn facts<'a>(&'a self, visit: &Visit<'a>) -> RequestFacts<'a> {
        let mut f = RequestFacts::new(visit.method);
        if let Some(v) = visit.fetch_site {
            f = f.fetch_site(v);
        }
        if let Some(v) = visit.origin {
            f = f.origin(v);
        }
        if let Some(v) = visit.referer {
            f = f.referer(v);
        }
        f
    }

    /// The CSRF engine, for a web framework that checks tokens itself (web-net's
    /// `Builder::csrf_engine`): both layers then verify one token with one key and
    /// one binding.
    #[must_use]
    pub fn csrf(&self) -> &Csrf {
        &self.csrf
    }

    /// A CSRF token for a form on a guest's page (the login form). Reuses
    /// the visitor's pre-session cookie or makes one; nothing is stored on
    /// the server.
    ///
    /// # Errors
    ///
    /// [`RefusalKind::Unavailable`] if the random source fails.
    pub fn login_form(&self, stage: &Cleared, visit: &Visit<'_>) -> Result<FormToken, Refusal> {
        let _ = stage;
        let fail = || Refusal::new(RefusalKind::Unavailable);
        let (pre, set_cookie) = match visit.cookie(PRE_SESSION_COOKIE) {
            crate::visit::Located::Found(v) if v.len() == 43 => (v.to_vec(), None),
            _ => {
                let mut raw = [0u8; 32];
                mod_rand::tier3::fill_bytes(&mut raw).map_err(|_| fail())?;
                let value = b64(&raw);
                let cookie = SetCookie::new(PRE_SESSION_COOKIE, &value)
                    .map_err(|_| fail())?
                    .encode();
                (value.into_bytes(), Some(cookie))
            }
        };
        let token = self
            .csrf
            .issue_at(
                &Binding::new(&pre),
                self.clock.now().as_secs(),
                &mut OsRandom,
            )
            .map_err(|_| fail())?;
        Ok(FormToken {
            token: token.as_str().to_owned(),
            set_cookie,
        })
    }

    fn check_login_csrf(&self, visit: &Visit<'_>, token: &[u8]) -> bool {
        let crate::visit::Located::Found(pre) = visit.cookie(PRE_SESSION_COOKIE) else {
            return false;
        };
        let verdict = self.csrf.check_at(
            &self.facts(visit),
            &Binding::new(pre),
            token,
            self.clock.now().as_secs(),
        );
        if let Err(r) = &verdict {
            self.signal(csrf_signal(r.reason()), visit, None);
        }
        verdict.is_ok()
    }

    /// A CSRF token for a signed-in page's forms, bound to the session.
    ///
    /// # Errors
    ///
    /// [`RefusalKind::NeedsSignIn`] for a guest.
    pub fn csrf_token(&self, stage: &Cleared) -> Result<String, Refusal> {
        let sid = stage
            .identity()
            .session()
            .ok_or(Refusal::new(RefusalKind::NeedsSignIn))?;
        let token = self
            .csrf
            .issue_at(
                &Binding::new(sid.as_bytes()),
                self.clock.now().as_secs(),
                &mut OsRandom,
            )
            .map_err(|_| Refusal::new(RefusalKind::Unavailable))?;
        Ok(token.as_str().to_owned())
    }

    /// Check a signed-in form's CSRF token and the request's origin facts.
    ///
    /// # Errors
    ///
    /// [`RefusalKind::Csrf`] (403).
    pub fn check_csrf(
        &self,
        stage: &Cleared,
        visit: &Visit<'_>,
        token: &[u8],
    ) -> Result<(), Refusal> {
        let Some(sid) = stage.identity().session() else {
            return Err(Refusal::new(RefusalKind::NeedsSignIn));
        };
        let verdict = self.csrf.check_at(
            &self.facts(visit),
            &Binding::new(sid.as_bytes()),
            token,
            self.clock.now().as_secs(),
        );
        if let Err(r) = &verdict {
            self.signal(csrf_signal(r.reason()), visit, stage.user());
            return Err(Refusal::new(RefusalKind::Csrf));
        }
        Ok(())
    }

    // ------------------------------------------------- sign-in, sign-out

    /// `POST /login` (rule: guests only). Checks the CSRF token, then the
    /// password inside the gate. Argon2id runs here: call it off any
    /// connection-serving thread.
    #[must_use]
    pub fn login(&self, stage: &Cleared, visit: &Visit<'_>, form: LoginForm<'_>) -> Login {
        if !stage.is_guest() {
            return Login::Failed(LoginFailed::new(LoginFailure::AlreadySignedIn));
        }
        if !self.check_login_csrf(visit, form.csrf) {
            return Login::Failed(LoginFailed::new(LoginFailure::Csrf));
        }
        let p = self.presented(visit);
        let out = self.auth.sign_in(form.identifier, form.password, &p);
        self.finish(out, visit)
    }

    /// The code form after [`Login::SecondFactor`].
    #[must_use]
    pub fn second_factor(&self, stage: &Cleared, visit: &Visit<'_>, form: CodeForm<'_>) -> Login {
        if !stage.is_guest() {
            return Login::Failed(LoginFailed::new(LoginFailure::AlreadySignedIn));
        }
        if !self.check_login_csrf(visit, form.csrf) {
            return Login::Failed(LoginFailed::new(LoginFailure::Csrf));
        }
        let p = self.presented(visit);
        let out = self.auth.second_factor(form.challenge, form.code, &p);
        self.finish(out, visit)
    }

    /// Ask the signed-in account for a fresh authenticator code, for example
    /// before a dangerous action, as [`AuthGate::check_totp`]: each account
    /// gets [`auth_gate::STEP_UP_CHECKS`] checks per
    /// [`auth_gate::STEP_UP_PERIOD`], right or wrong, on a count of its own
    /// (failed sign-ins don't use it up, and a sign-in lock doesn't refuse
    /// it). A code works once, and recovery codes are not accepted. Every
    /// check for a signed-in account is audited (`auth.factor.totp.checked`);
    /// a guest is refused before that. Check the form's CSRF token first
    /// ([`check_csrf`](Self::check_csrf), or web-net does).
    ///
    /// The answer is good for this request only: run the one action it
    /// guards in the same request, and do not keep it as a pass for later
    /// ones. The next dangerous action asks for a new code.
    ///
    /// ```ignore
    /// gk.check_csrf(&cleared, &visit, form.csrf)?;
    /// match gk.check_totp(&cleared, &visit, form.code) {
    ///     Ok(()) => delete_the_site(),
    ///     Err(refused) => show(refused.message()),
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// A [`LoginFailed`]: [`LoginFailure::NotSignedIn`] for a guest (or a
    /// stage from another gatekeeper),
    /// [`LoginFailure::Credentials`] with the reason for a refused code,
    /// [`LoginFailure::Unavailable`] when a store could not answer. The
    /// [`message`](LoginFailed::message) is the same for all of them.
    pub fn check_totp(
        &self,
        stage: &Cleared,
        visit: &Visit<'_>,
        code: &str,
    ) -> Result<(), LoginFailed> {
        // A stage from another gatekeeper names an account in other stores.
        let user = stage.user().filter(|_| stage.inner.issuer == self.id);
        let Some(user) = user else {
            return Err(LoginFailed::new(LoginFailure::NotSignedIn));
        };
        let p = self.presented(visit);
        let res = self.auth.check_totp(user, code, &p);
        let (outcome, detail) = match &res {
            Ok(()) => (Outcome::Success, format!("user={user}")),
            Err(f) if f.reason() == FailureReason::Unavailable => (
                Outcome::Error,
                format!("user={user} reason={:?}", f.reason()),
            ),
            Err(f) => (
                Outcome::Denied,
                format!("user={user} reason={:?}", f.reason()),
            ),
        };
        self.audit.record(&AuditEvent::new(
            Some(user),
            AuditAction::TotpChecked,
            detail,
            outcome,
        ));
        res.map_err(|f| LoginFailed::of(&f))
    }

    /// A challenge for a passkey proof of one dangerous action, for
    /// `navigator.credentials.get` with `userVerification: "required"`. It
    /// works once, for [`auth_gate::ACTION_PROOF_TTL`], and only for this
    /// session and this `action`: a short text naming what the person is
    /// about to do, the same one [`check_passkey`](Self::check_passkey) is
    /// given.
    ///
    /// What the person sees (Windows Hello, Touch ID, a phone) never names
    /// the action. The page that asks must say what it is.
    ///
    /// # Errors
    ///
    /// [`LoginFailure::NotSignedIn`] for a guest,
    /// [`LoginFailure::Unavailable`] when no random bytes could be had.
    pub fn action_challenge(
        &self,
        stage: &Cleared,
        action: &str,
    ) -> Result<Challenge, LoginFailed> {
        let (user, session) = self.member_of(stage)?;
        self.auth
            .action_challenge(user, session, action)
            .map_err(|_| LoginFailed::new(LoginFailure::Unavailable))
    }

    /// Check a passkey proof for one dangerous action, as
    /// [`AuthGate::check_passkey`]: a challenge from
    /// [`action_challenge`](Self::action_challenge) for the same session and
    /// `action`, signed by one of the account's passkeys with the person
    /// verified. Every check for a signed-in account is audited
    /// (`auth.factor.passkey.checked`); a guest is refused before that.
    ///
    /// # Errors
    ///
    /// [`LoginFailure::NotSignedIn`] for a guest,
    /// [`LoginFailure::Credentials`] with the reason for a refused proof,
    /// [`LoginFailure::Unavailable`] when a store could not answer.
    pub fn check_passkey(
        &self,
        stage: &Cleared,
        visit: &Visit<'_>,
        rp: &RelyingParty,
        action: &str,
        proof: Assertion<'_>,
    ) -> Result<(), LoginFailed> {
        let (user, session) = self.member_of(stage)?;
        let p = self.presented(visit);
        let res = self
            .auth
            .check_passkey(user, session, action, rp, proof, &p);
        let (outcome, detail) = match &res {
            Ok(()) => (Outcome::Success, format!("user={user}")),
            Err(f) if f.reason() == FailureReason::Unavailable => (
                Outcome::Error,
                format!("user={user} reason={:?}", f.reason()),
            ),
            Err(f) => (
                Outcome::Denied,
                format!("user={user} reason={:?}", f.reason()),
            ),
        };
        self.audit.record(&AuditEvent::new(
            Some(user),
            AuditAction::PasskeyChecked,
            detail,
            outcome,
        ));
        res.map_err(|f| LoginFailed::of(&f))
    }

    /// The account and session of a signed-in stage cleared by this
    /// gatekeeper.
    fn member_of(&self, stage: &Cleared) -> Result<(UserId, SessionId), LoginFailed> {
        // A stage from another gatekeeper names an account in other stores.
        let mine = stage.inner.issuer == self.id;
        match (stage.user(), stage.identity().session()) {
            (Some(user), Some(session)) if mine => Ok((user, session)),
            _ => Err(LoginFailed::new(LoginFailure::NotSignedIn)),
        }
    }

    /// Sign in with a passkey assertion (rule: guests only).
    #[must_use]
    pub fn login_passkey(
        &self,
        stage: &Cleared,
        visit: &Visit<'_>,
        rp: &RelyingParty,
        form: PasskeyForm<'_>,
    ) -> Login {
        if !stage.is_guest() {
            return Login::Failed(LoginFailed::new(LoginFailure::AlreadySignedIn));
        }
        if !self.check_login_csrf(visit, form.csrf) {
            return Login::Failed(LoginFailed::new(LoginFailure::Csrf));
        }
        let p = self.presented(visit);
        let out = self.auth.sign_in_passkey(
            rp,
            form.credential,
            form.client_data_json,
            form.authenticator_data,
            form.signature,
            &p,
        );
        self.finish(out, visit)
    }

    fn finish(&self, out: SignIn, visit: &Visit<'_>) -> Login {
        match out {
            SignIn::Verified(v) => match self.start_session(v, visit) {
                Ok(s) => Login::SignedIn(s),
                Err(_) => Login::Failed(LoginFailed::new(LoginFailure::Unavailable)),
            },
            SignIn::NeedsSecondFactor(c) => Login::SecondFactor(SecondFactor {
                challenge: c.to_text(),
            }),
            // Turned away before anything was checked: load, not a decision
            // about anybody, and a flood must not fill the audit log.
            SignIn::Failed(f) if f.reason() == FailureReason::Busy => {
                Login::Failed(LoginFailed::of(&f))
            }
            SignIn::Failed(f) => {
                self.audit.record(&AuditEvent::new(
                    None,
                    AuditAction::SignInFailed,
                    format!(
                        "reason={:?} source={}",
                        f.reason(),
                        source_prefix(visit.peer)
                    ),
                    Outcome::Denied,
                ));
                Login::Failed(LoginFailed::of(&f))
            }
        }
    }

    fn start_session(&self, v: Verified, visit: &Visit<'_>) -> Result<SignedIn, AuthError> {
        let user = v.user();
        let account = self
            .auth
            .identities()
            .account(user)?
            .ok_or(AuthError::Store(StoreError::NotFound))?;
        let perms = self.schema.grants(account.roles.iter());
        let mut attrs = Attrs::new();
        for (name, value) in &account.attrs {
            if let Some(id) = self.schema.attribute(name) {
                attrs.set(id, *value);
            }
        }
        if let Some(src) = &self.attributes {
            src.load(user, &self.schema, &mut attrs)?;
        }
        let payload = subject::encode(self.fingerprint, perms, account.tenant, &attrs)?;
        let known = self.auth.device_token(&v)?;
        let issued = self.auth.issue(v, payload, &self.presented(visit))?;
        let mut cookies = Vec::with_capacity(3);
        if let Some(name) = self.locator.cookie_name() {
            let max_age = self.auth.session_policy().absolute.as_secs().max(1);
            let c = cookie_net::session_cookie(name, issued.token.as_str(), max_age)
                .map_err(|_| AuthError::InvalidInput("session cookie"))?;
            cookies.push(c.encode());
        }
        if let Some(c) = self.known_cookie(&known)? {
            cookies.push(c);
        }
        if let Ok(c) = SetCookie::delete(PRE_SESSION_COOKIE) {
            cookies.push(c.encode());
        }
        self.audit.record(&AuditEvent::new(
            Some(user),
            AuditAction::SignIn,
            format!("session={}", issued.record.id),
            Outcome::Success,
        ));
        Ok(SignedIn {
            user,
            token: issued.token,
            known,
            cookies,
        })
    }

    /// `POST /logout` (rule: signed in). Checks the CSRF token, ends the
    /// session on the server, and clears the cookie.
    ///
    /// # Errors
    ///
    /// [`RefusalKind::NeedsSignIn`] for a guest, [`RefusalKind::Csrf`] for a
    /// bad token.
    pub fn logout(
        &self,
        stage: Cleared,
        visit: &Visit<'_>,
        csrf: &[u8],
    ) -> Result<SignedOut, Refusal> {
        self.check_csrf(&stage, visit, csrf)?;
        let Some(digest) = stage.inner.digest else {
            return Err(Refusal::new(RefusalKind::NeedsSignIn));
        };
        self.auth
            .sessions()
            .end(&digest, EndReason::SignedOut, self.clock.now())
            .map_err(|_| Refusal::new(RefusalKind::Unavailable))?;
        self.audit.record(&AuditEvent::new(
            stage.user(),
            AuditAction::SignOut,
            stage
                .identity()
                .session()
                .map_or_else(String::new, |s| format!("session={s}")),
            Outcome::Success,
        ));
        Ok(SignedOut {
            set_cookie: self.clear_cookie(),
        })
    }

    // ------------------------------------------------------------ admin

    /// Create an account with a password and roles.
    ///
    /// # Errors
    ///
    /// As [`AuthGate::create_account`].
    pub fn create_account(
        &self,
        identifier: &str,
        password: &str,
        standing: Standing,
        roles: &[&str],
    ) -> Result<UserId, AuthError> {
        let user = self
            .auth
            .create_account(identifier, password, standing, roles)?;
        self.audit.record(&AuditEvent::new(
            None,
            AuditAction::AccountCreated,
            format!("user={user}"),
            Outcome::Success,
        ));
        Ok(user)
    }

    /// Set an account's standing (ban, suspend, lift), recorded with who did
    /// it. A ban ends every session at once.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn set_standing(
        &self,
        user: UserId,
        standing: Standing,
        by: Actor,
    ) -> Result<(), AuthError> {
        let class = standing.class();
        let res = self.auth.set_standing(user, standing);
        let actor = match by {
            Actor::Admin(a) => Some(a),
            Actor::System => None,
        };
        self.audit.record(&AuditEvent::new(
            actor,
            AuditAction::StandingChanged,
            format!("user={user} standing={class:?}"),
            if res.is_ok() {
                Outcome::Success
            } else {
                Outcome::Error
            },
        ));
        res
    }

    /// Replace an account's roles. Its sessions end, so the next sign-in
    /// carries the new permissions.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn set_roles(&self, user: UserId, roles: &[&str], by: Actor) -> Result<(), AuthError> {
        self.auth.identities().set_roles(user, roles)?;
        self.auth.sign_out_everywhere(user)?;
        let actor = match by {
            Actor::Admin(a) => Some(a),
            Actor::System => None,
        };
        self.audit.record(&AuditEvent::new(
            actor,
            AuditAction::RolesChanged,
            format!("user={user} roles={}", roles.join(",")),
            Outcome::Success,
        ));
        Ok(())
    }

    fn audited<T>(
        &self,
        user: UserId,
        by: Actor,
        action: AuditAction,
        detail: &str,
        res: Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let actor = match by {
            Actor::Admin(a) => Some(a),
            Actor::System => Some(user),
        };
        self.audit.record(&AuditEvent::new(
            actor,
            action,
            format!("user={user}{detail}"),
            if res.is_ok() {
                Outcome::Success
            } else {
                Outcome::Error
            },
        ));
        res
    }

    /// Start TOTP enrolment (audited). `by` is the account itself
    /// ([`Actor::System`]) or an administrator.
    ///
    /// # Errors
    ///
    /// As [`AuthGate::enroll_totp`].
    pub fn enroll_totp(&self, user: UserId, by: Actor) -> Result<auth_gate::TotpSecret, AuthError> {
        let res = self.auth.enroll_totp(user);
        self.audited(user, by, AuditAction::TotpEnrolled, "", res)
    }

    /// Confirm TOTP enrolment with a first code (audited when it confirms).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::confirm_totp`].
    pub fn confirm_totp(&self, user: UserId, code: &str, by: Actor) -> Result<bool, AuthError> {
        let res = self.auth.confirm_totp(user, code);
        if matches!(res, Ok(false)) {
            return res;
        }
        self.audited(user, by, AuditAction::TotpConfirmed, "", res)
    }

    /// Remove TOTP (audited).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::remove_totp`].
    pub fn remove_totp(&self, user: UserId, by: Actor) -> Result<(), AuthError> {
        let res = self.auth.remove_totp(user);
        self.audited(user, by, AuditAction::TotpRemoved, "", res)
    }

    /// Issue new recovery codes (audited; the codes are never logged).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::new_recovery_codes`].
    pub fn new_recovery_codes(
        &self,
        user: UserId,
        by: Actor,
    ) -> Result<Vec<crypt_io::Zeroizing<String>>, AuthError> {
        let res = self.auth.new_recovery_codes(user);
        self.audited(user, by, AuditAction::RecoveryCodesIssued, "", res)
    }

    /// Register a passkey (audited).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::register_passkey`], as [`AuthError::InvalidInput`].
    pub fn register_passkey(
        &self,
        user: UserId,
        rp: &RelyingParty,
        client_data_json: &[u8],
        authenticator_data: &[u8],
        by: Actor,
    ) -> Result<(), AuthError> {
        let res = self
            .auth
            .register_passkey(user, rp, client_data_json, authenticator_data)
            .map_err(|_| AuthError::InvalidInput("passkey registration"));
        self.audited(user, by, AuditAction::PasskeyAdded, "", res)
    }

    /// Remove a passkey (audited).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::remove_passkey`].
    pub fn remove_passkey(
        &self,
        user: UserId,
        credential: &[u8],
        by: Actor,
    ) -> Result<bool, AuthError> {
        let res = self.auth.remove_passkey(user, credential);
        self.audited(user, by, AuditAction::PasskeyRemoved, "", res)
    }

    /// End every session of an account (audited).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::sign_out_everywhere`].
    pub fn sign_out_everywhere(&self, user: UserId, by: Actor) -> Result<u32, AuthError> {
        let res = self.auth.sign_out_everywhere(user);
        let detail = match &res {
            Ok(n) => format!(" ended={n}"),
            Err(_) => String::new(),
        };
        self.audited(user, by, AuditAction::SignOutEverywhere, &detail, res)
    }

    /// Change a password. Every session of the account and every other
    /// known browser end; the browser in `visit` stays known, and the
    /// `Set-Cookie` value for it ([`KNOWN_BROWSER_COOKIE`]) comes back, so
    /// the owner who changes the password during an attack still gets
    /// straight in. `None` when sessions don't use cookies.
    ///
    /// Call it only after a proof of identity: the old password, typed
    /// again, or the link from a password-reset email. Never from a session
    /// alone, or a stolen session could take the account.
    ///
    /// Audited as `auth.password.changed`, also when the password changed
    /// but the sessions could not be ended ([`AuthError::SessionsLeft`]):
    /// then end them with [`sign_out_everywhere`](Self::sign_out_everywhere).
    ///
    /// # Errors
    ///
    /// As [`AuthGate::change_password`].
    pub fn change_password(
        &self,
        user: UserId,
        new_password: &str,
        visit: &Visit<'_>,
    ) -> Result<Option<String>, AuthError> {
        let known = match self
            .auth
            .change_password(user, new_password, &self.presented(visit))
        {
            Ok(known) => known,
            Err(e @ AuthError::SessionsLeft(_)) => {
                self.audit.record(&AuditEvent::new(
                    Some(user),
                    AuditAction::PasswordChanged,
                    format!("user={user} sessions=left"),
                    Outcome::Error,
                ));
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.audit.record(&AuditEvent::new(
            Some(user),
            AuditAction::PasswordChanged,
            format!("user={user}"),
            Outcome::Success,
        ));
        self.known_cookie(&known)
    }

    /// Make the browser known for somebody already signed in, after they
    /// type their password again, as [`AuthGate::confirm_password`]: for
    /// people who were signed in before the update to 0.11 and so have no
    /// known-browser cookie yet. Returns the `Set-Cookie` value, or `None`
    /// when sessions don't use cookies. Audited as
    /// `auth.password.confirmed`.
    ///
    /// # Errors
    ///
    /// [`LoginFailure::NotSignedIn`] for a guest,
    /// [`LoginFailure::Credentials`] with the reason for a wrong password or
    /// a used-up count, [`LoginFailure::Unavailable`] when a store could not
    /// answer.
    pub fn confirm_password(
        &self,
        stage: &Cleared,
        visit: &Visit<'_>,
        password: &str,
    ) -> Result<Option<String>, LoginFailed> {
        let (user, session) = self.member_of(stage)?;
        let res = self
            .auth
            .confirm_password(user, session, password, &self.presented(visit));
        let (outcome, detail) = match &res {
            Ok(_) => (Outcome::Success, format!("user={user}")),
            Err(f) if f.reason() == FailureReason::Unavailable => (
                Outcome::Error,
                format!("user={user} reason={:?}", f.reason()),
            ),
            Err(f) => (
                Outcome::Denied,
                format!("user={user} reason={:?}", f.reason()),
            ),
        };
        self.audit.record(&AuditEvent::new(
            Some(user),
            AuditAction::PasswordConfirmed,
            detail,
            outcome,
        ));
        match res {
            Ok(known) => self
                .known_cookie(&known)
                .map_err(|_| LoginFailed::new(LoginFailure::Unavailable)),
            Err(f) => Err(LoginFailed::of(&f)),
        }
    }

    fn known_cookie(&self, known: &DeviceToken) -> Result<Option<String>, AuthError> {
        if self.locator.cookie_name().is_none() {
            return Ok(None);
        }
        let c = cookie_net::session_cookie(
            KNOWN_BROWSER_COOKIE,
            known.as_str(),
            auth_gate::DEVICE_TTL.as_secs(),
        )
        .map_err(|_| AuthError::InvalidInput("known-browser cookie"))?;
        Ok(Some(c.encode()))
    }

    /// Forget the addresses an account signed in from, as
    /// [`AuthGate::forget_known_addresses`]. They are personal data: call
    /// this when you delete the account.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn forget_known_addresses(&self, user: UserId) -> Result<(), AuthError> {
        self.auth.forget_known_addresses(user)
    }
}

impl Authenticator for Gatekeeper {
    fn authenticate(&self, _stage: Inspected, visit: &Visit<'_>) -> Result<Identified, Refusal> {
        let p = self.presented(visit);
        match self.auth.authenticate(&p) {
            Authentication::Guest(g) => {
                let mut id = Identified::guest(if g.clear_cookie() {
                    self.clear_cookie()
                } else {
                    None
                });
                id.issuer = self.id;
                if let crate::visit::Located::Found(pre) = visit.cookie(PRE_SESSION_COOKIE) {
                    id.pre = pre.try_into().ok();
                }
                Ok(id)
            }
            Authentication::Member(m) => match subject::decode(&m, self.fingerprint) {
                Some(subject) => Ok(Identified {
                    identity: Identity::Member {
                        user: subject::user_of(&subject),
                        session: m.session_id(),
                        subject,
                    },
                    digest: Some(*m.digest()),
                    set_cookie: None,
                    pre: None,
                    issuer: self.id,
                }),
                // Written for another schema (a redeploy changed the
                // permission list) or garbled: end it, never reinterpret it.
                None => {
                    let _ = self.auth.end_session(&m);
                    Ok(Identified::guest(self.clear_cookie()))
                }
            },
            Authentication::Refused(AuthRefusal::Banned { until }) => {
                Err(Refusal::new(RefusalKind::Banned { until }).with_cookie(self.clear_cookie()))
            }
        }
    }
}

/// The network prefix of an address, for audit: /24 for IPv4, /48 for IPv6.
fn source_prefix(ip: core::net::IpAddr) -> String {
    match ip {
        core::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        core::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

fn b64(raw: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity((raw.len() * 8).div_ceil(6));
    for c in raw.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        for i in 0..=c.len() {
            s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    s
}

/// The signal for a CSRF refusal, by how bad its reason is: a forgery
/// (a bad signature, a cross-site request, a replay), an old tab, or
/// anything in between.
fn csrf_signal(reason: Reason) -> SignalKind {
    match reason.severity() {
        20.. => SignalKind::CsrfForged,
        0..=1 => SignalKind::CsrfStale,
        _ => SignalKind::CsrfRejected,
    }
}
