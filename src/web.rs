//! web-net's gate checkpoints, implemented by the [`Gatekeeper`] (feature
//! `web-net`).
//!
//! web-net authenticates once per request and authorizes each route with
//! the route's [`Rule`]; its handlers receive a context it builds only after
//! authorization passed, so the stage guarantee holds there too.

use core::net::{IpAddr, Ipv4Addr};
use std::vec::Vec;

use access_gate::{DenialKind as AccessDenial, Rule};
use web_net::{Denial, PoolClaim, Request, WorkClass};

use crate::{
    gatekeeper::{Authenticator, Gatekeeper},
    refusal::{Refusal, RefusalKind},
    stage::{Identified, Inspected},
    visit::Visit,
};

impl web_net::Identity for Identified {
    fn is_guest(&self) -> bool {
        Identified::is_guest(self)
    }

    /// The session's public id for a signed-in visitor; the pre-session
    /// cookie's value for a guest who has one.
    fn csrf_binding(&self) -> Option<&[u8]> {
        Identified::csrf_binding(self)
    }

    /// The `Set-Cookie` that clears a dead session cookie, when the gate
    /// produced one. web-net writes it on the reply.
    fn set_cookie(&self) -> Option<&str> {
        Identified::set_cookie(self)
    }
}

/// The web-net denial for a gate refusal, carrying the refusal's
/// `Set-Cookie` (a cleared session cookie) when it has one. The code is for
/// logs and events.
#[must_use]
pub fn denial(refusal: &Refusal) -> Denial {
    let d = denial_kind(refusal);
    match refusal.set_cookie() {
        Some(c) => d.with_cookie(c),
        None => d,
    }
}

fn denial_kind(refusal: &Refusal) -> Denial {
    match refusal.kind() {
        RefusalKind::NeedsSignIn => Denial::sign_in("gate.sign_in"),
        RefusalKind::Forbidden(AccessDenial::StaleFactor) => Denial::sign_in("gate.step_up"),
        RefusalKind::GuestOnly => Denial::forbidden("gate.guest_only"),
        RefusalKind::Banned { .. } => Denial::forbidden("gate.banned"),
        RefusalKind::Csrf => Denial::forbidden("gate.csrf"),
        // The stores could not answer: a retryable 503, never "forbidden".
        RefusalKind::Unavailable => Denial::unavailable("gate.unavailable"),
        RefusalKind::ForeignStage => Denial::forbidden("gate.foreign_stage"),
        _ => Denial::forbidden("gate.forbidden"),
    }
}

/// The gates' view of a web-net request. `cookie_lines` holds every
/// `Cookie` field line of the request when there is more than one (HTTP/2
/// crumbs); pass an empty slice otherwise.
#[must_use]
pub fn visit<'a>(req: &Request<'a>, cookie_lines: &'a [&'a [u8]]) -> Visit<'a> {
    let peer = req
        .client()
        .addr()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let method: &'static str = req.method().as_str().unwrap_or("EXTENSION");
    let mut v = Visit::new(peer)
        .method(method.as_bytes())
        .cookie_header(req.header("cookie"))
        .authorization(req.header("authorization"))
        .user_agent(req.header("user-agent"))
        .fetch_site(req.header("sec-fetch-site"))
        .origin(req.header("origin"))
        .referer(req.header("referer"));
    if cookie_lines.len() > 1 {
        v = v.cookie_lines(cookie_lines);
    }
    v
}

impl Gatekeeper {
    /// A web-net app with this gatekeeper as its gate and its CSRF engine as
    /// the app's, so web-net and the sign-in handlers check a form's token
    /// with one key and one binding. Keep a clone of the gatekeeper for the
    /// login and logout handlers.
    ///
    /// Mark the routes that check a password (sign-in, typing the password
    /// again, changing it, making an account) `.work(WorkClass::Io)`: a
    /// password check is slow on purpose, and there it waits off the worker
    /// that answers everything else. The app's Io pool gets the threads the
    /// [`HashCap`](auth_gate::HashCap) can hold plus web-net's 16 for every
    /// other Io route, and web-net's queue. A later
    /// `.pool(WorkClass::Io, ..)` replaces that; a pool with no more
    /// threads than the cap can hold is refused when the app is built.
    ///
    /// The same as `App::with_gate(gk.clone()).csrf_engine(gk.csrf().clone())`
    /// plus that pool; use that form to give web-net a CSRF engine of your
    /// own.
    #[must_use]
    pub fn web_app(&self) -> web_net::Builder<Gatekeeper> {
        let (threads, queue) = web_net::DEFAULT_IO_POOL;
        web_net::App::with_gate(self.clone())
            .csrf_engine(self.csrf().clone())
            .pool(
                WorkClass::Io,
                self.auth().hash_cap().threads() + threads,
                queue,
            )
    }
}

impl web_net::Gate for Gatekeeper {
    type Identity = Identified;
    type Rule = Rule;

    fn authenticate(&self, req: &Request<'_>) -> Result<Identified, Denial> {
        // Several Cookie lines are rare outside HTTP/2; only then collect them.
        let mut all = req.raw().head().header_all("cookie");
        let lines: Vec<&[u8]> = match (all.next(), all.next()) {
            (Some(a), Some(b)) => [a, b].into_iter().chain(all).collect(),
            _ => Vec::new(),
        };
        Authenticator::authenticate(self, Inspected::new(), &visit(req, &lines))
            .map_err(|r| denial(&r))
    }

    fn authorize(&self, who: &Identified, rule: &Rule, _req: &Request<'_>) -> Result<(), Denial> {
        self.check(who, rule, None).map_err(|r| denial(&r))
    }

    /// Io work needs more threads than the hash cap can hold: its places
    /// and both lanes of waiters, plus one for anything else. web-net
    /// refuses to build an app whose Io pool is smaller, when a route uses
    /// it, so a pool set too small is found at the start.
    fn pool_needs(&self, class: WorkClass) -> usize {
        match class {
            WorkClass::Io => self.auth().hash_cap().threads() + 1,
            _ => 0,
        }
    }

    /// Counted by the client address, as web-net counts it. A request with
    /// a known-browser cookie that is signed by this gate and not too old
    /// has a place kept for its account: somebody who signed in on this
    /// browser before gets in while strangers fill the pool. The address
    /// still counts, so one client with many such cookies holds no more
    /// than its share.
    fn pool_claim(&self, _who: &Identified, req: &Request<'_>) -> PoolClaim {
        let claim = PoolClaim::of(req);
        let mut all = req.raw().head().header_all("cookie");
        let lines: Vec<&[u8]> = match (all.next(), all.next()) {
            (Some(a), Some(b)) => [a, b].into_iter().chain(all).collect(),
            _ => Vec::new(),
        };
        match visit(req, &lines).cookie(crate::KNOWN_BROWSER_COOKIE) {
            crate::visit::Located::Found(c) => match self.auth().known_browser(c) {
                Some(user) => claim.kept_for(user.as_u128()),
                None => claim,
            },
            _ => claim,
        }
    }
}

#[cfg(test)]
mod tests {
    use web_net::DenialKind;

    use super::*;

    #[test]
    fn refusals_map_and_keep_their_cookie() {
        let banned = Refusal::new(RefusalKind::Banned { until: None })
            .with_cookie(Some("__Host-sid=; Max-Age=0".into()));
        let d = denial(&banned);
        assert_eq!(d.kind(), DenialKind::Forbidden);
        assert_eq!(d.code(), "gate.banned");
        assert_eq!(d.cookie(), Some("__Host-sid=; Max-Age=0"));

        let sign_in = denial(&Refusal::new(RefusalKind::NeedsSignIn));
        assert_eq!(sign_in.kind(), DenialKind::SignIn);
        assert_eq!(sign_in.cookie(), None);
        let down = denial(&Refusal::new(RefusalKind::Unavailable));
        assert_eq!(down.kind(), DenialKind::Unavailable);
        assert_eq!(down.status(), 503, "retryable, never forbidden");
        let step_up = denial(&Refusal::new(RefusalKind::Forbidden(
            AccessDenial::StaleFactor,
        )));
        assert_eq!(step_up.code(), "gate.step_up");
    }

    #[test]
    fn authorization_denials_carry_no_cookie() {
        let schema = access_gate::Schema::builder("web").build().unwrap();
        let gk = Gatekeeper::builder(schema, auth_gate::GateKeys::derive(&[4; 32]).unwrap())
            .unwrap()
            .origin("https://example.com")
            .build()
            .unwrap();
        let dead = Identified::guest(Some("__Host-sid=; Max-Age=0".into()));
        let refusal = gk.check(&dead, &Rule::signed_in(), None).unwrap_err();
        let d = denial(&refusal);
        assert_eq!(d.kind(), DenialKind::SignIn);
        assert_eq!(d.cookie(), None, "web-net writes Identity::set_cookie once");
    }

    #[test]
    fn identity_hands_web_net_the_cookie() {
        let dead = Identified::guest(Some("__Host-sid=; Max-Age=0".into()));
        assert!(web_net::Identity::is_guest(&dead));
        assert_eq!(dead.set_cookie(), Some("__Host-sid=; Max-Age=0"));
        assert_eq!(
            web_net::Identity::set_cookie(&dead),
            Some("__Host-sid=; Max-Age=0")
        );
        assert_eq!(Identified::guest(None).csrf_binding(), None);
    }
}
