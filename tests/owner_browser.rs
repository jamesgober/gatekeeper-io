//! What happens to the owner's browser: a password change during an
//! attack, the cookie's flags, and the settings the gate gets from here.
use std::{net::IpAddr, sync::Arc, time::Duration};

use gatekeeper_io::*;

const PW: &str = "correct horse battery staple";
const NEW: &str = "a brand new passphrase";
const ORIGIN: &str = "https://example.com";

struct Site {
    gk: Gatekeeper,
    clock: Arc<ManualClock>,
}

fn site(trust: PeerTrust) -> Site {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_800_000_000)));
    let gk = Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[13; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(clock.clone())
    .peer_trust(trust)
    .origin(ORIGIN)
    .build()
    .unwrap();
    Site { gk, clock }
}

fn login(gk: &Gatekeeper, ip: IpAddr, cookies: &str, password: &str) -> Login {
    let guests = Rule::guest_only();
    let get =
        |c: &'static str| Visit::new(ip).cookie_header((!c.is_empty()).then_some(c.as_bytes()));
    let page = gk
        .authorize(
            gk.authenticate(Inspected::new(), &get("")).unwrap(),
            &guests,
        )
        .unwrap();
    let form = gk.login_form(&page, &get("")).unwrap();
    let pre = form
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let jar = if cookies.is_empty() {
        pre
    } else {
        format!("{cookies}; {pre}")
    };
    let v = Visit::new(ip)
        .cookie_header(Some(jar.as_bytes()))
        .method(b"POST")
        .fetch_site(Some(b"same-origin"))
        .origin(Some(ORIGIN.as_bytes()));
    let page = gk
        .authorize(gk.authenticate(Inspected::new(), &v).unwrap(), &guests)
        .unwrap();
    gk.login(
        &page,
        &v,
        LoginForm {
            identifier: "owner@example.com",
            password,
            csrf: form.token().as_bytes(),
        },
    )
}

fn crowd(i: u32) -> IpAddr {
    std::net::Ipv4Addr::from(0x0a00_0001 + (i << 8)).into()
}

/// The owner changes the password while somebody guesses, as the docs tell
/// them to, and comes back from the same browser and the same address.
#[test]
fn the_owners_browser_is_still_known_after_a_password_change() {
    let s = site(PeerTrust::Real);
    let user =
        s.gk.create_account("owner@example.com", PW, Standing::Active, &[])
            .unwrap();
    let home: IpAddr = "198.51.100.31".parse().unwrap();
    let Login::SignedIn(si) = login(&s.gk, home, "", PW) else {
        panic!()
    };
    let known = si
        .set_cookies()
        .find(|c| c.starts_with(KNOWN_BROWSER_COOKIE))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    for i in 0..30 {
        let _ = login(&s.gk, crowd(i), "", "a wrong guess");
    }
    assert!(matches!(login(&s.gk, home, &known, PW), Login::SignedIn(_)));
    // The change comes from the owner's browser, which gets a new cookie.
    let fresh =
        s.gk.change_password(
            user,
            NEW,
            &Visit::new(home).cookie_header(Some(known.as_bytes())),
        )
        .unwrap()
        .unwrap();
    let known = fresh.split(';').next().unwrap().to_owned();
    // The attacker goes on with fresh addresses, one per ration.
    let mut waited = 0;
    for i in 0..60 {
        let _ = login(&s.gk, crowd(100 + i), "", "a wrong guess");
        if matches!(login(&s.gk, home, &known, NEW), Login::SignedIn(_)) {
            break;
        }
        waited += 1;
        s.clock.advance(Duration::from_secs(30));
    }
    println!(
        "held out for {} s, one fresh address each 30 s",
        waited * 30
    );
    assert_eq!(waited, 0);
}

/// All of the cookie's flags, not only two.
#[test]
fn the_known_cookie_has_every_flag() {
    let s = site(PeerTrust::Real);
    s.gk.create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    let Login::SignedIn(si) = login(&s.gk, crowd(1), "", PW) else {
        panic!()
    };
    let c = si
        .set_cookies()
        .find(|c| c.starts_with(KNOWN_BROWSER_COOKIE))
        .unwrap()
        .to_owned();
    for flag in [
        "; Path=/",
        "; Max-Age=31536000",
        "; Secure",
        "; HttpOnly",
        "; SameSite=Lax",
    ] {
        assert!(c.contains(flag), "{flag} missing in {c}");
    }
    assert!(!c.contains("Domain"));
}

/// The builder hands the address setting on.
#[test]
fn peer_trust_reaches_the_gate() {
    for t in [PeerTrust::Real, PeerTrust::Unknown] {
        let s = site(t);
        assert_eq!(s.gk.auth().peer_trust(), t);
    }
}

fn known_of(si: &SignedIn) -> String {
    si.set_cookies()
        .find(|c| c.starts_with(KNOWN_BROWSER_COOKIE))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// The store passed to the builder is the one the gate counts in.
#[test]
fn the_throttle_store_reaches_the_gate() {
    let store = Arc::new(MemoryThrottle::new());
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_800_000_000)));
    let gk = Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[13; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(clock)
    .peer_trust(PeerTrust::Real)
    .throttle_store(store.clone())
    .origin(ORIGIN)
    .build()
    .unwrap();
    gk.create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    assert_eq!(store.len(Pool::Pairs), 0);
    let _ = login(&gk, crowd(1), "", "a wrong guess");
    assert!(store.len(Pool::Pairs) > 0);
    assert!(store.len(Pool::Addresses) > 0);
}

/// Forgetting the addresses through the gatekeeper forgets them in the gate.
#[test]
fn forgetting_known_addresses_works_from_here() {
    let s = site(PeerTrust::Real);
    let user =
        s.gk.create_account("owner@example.com", PW, Standing::Active, &[])
            .unwrap();
    let home: IpAddr = "198.51.100.31".parse().unwrap();
    assert!(matches!(login(&s.gk, home, "", PW), Login::SignedIn(_)));
    let press = |s: &Site, from: u32| {
        for i in from..from + 30 {
            let _ = login(&s.gk, crowd(i), "", "a wrong guess");
        }
    };
    press(&s, 0);
    // The address is known: straight in, no cookie.
    assert!(matches!(login(&s.gk, home, "", PW), Login::SignedIn(_)));
    s.gk.forget_known_addresses(user).unwrap();
    press(&s, 100);
    assert!(matches!(login(&s.gk, home, "", PW), Login::Failed(_)));
}

/// A person signed in before the update confirms the password once; the
/// browser is known from then on, and a guest can't do it.
#[test]
fn a_signed_in_person_confirms_the_password() {
    let s = site(PeerTrust::Real);
    s.gk.create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    let home: IpAddr = "198.51.100.31".parse().unwrap();
    let Login::SignedIn(si) = login(&s.gk, home, "", PW) else {
        panic!()
    };
    let session = si
        .set_cookies()
        .next()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(si.known_browser(), known_of(&si).split('=').nth(1).unwrap());
    let member = Rule::signed_in();
    let v = Visit::new(home).cookie_header(Some(session.as_bytes()));
    let stage =
        s.gk.authorize(s.gk.authenticate(Inspected::new(), &v).unwrap(), &member)
            .unwrap();
    assert!(s.gk.confirm_password(&stage, &v, "a wrong guess").is_err());
    let cookie = s.gk.confirm_password(&stage, &v, PW).unwrap().unwrap();
    assert!(cookie.starts_with(KNOWN_BROWSER_COOKIE));
    for flag in [
        "; Secure",
        "; HttpOnly",
        "; SameSite=Lax",
        "; Max-Age=31536000",
    ] {
        assert!(cookie.contains(flag), "{flag} missing in {cookie}");
    }
    let guests = Rule::guest_only();
    let g = Visit::new(home);
    let guest =
        s.gk.authorize(s.gk.authenticate(Inspected::new(), &g).unwrap(), &guests)
            .unwrap();
    assert!(s.gk.confirm_password(&guest, &g, PW).is_err());
}

fn session_of(si: &SignedIn) -> String {
    let c = si.set_cookies().next().unwrap();
    c.split(';').next().unwrap().to_owned()
}

/// A stage from one gatekeeper is nothing to another with the same keys,
/// wrong confirmations are audited as refused, and the address of a password
/// change is remembered.
#[test]
fn stages_and_audit_of_the_new_calls() {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_800_000_000)));
    let audit = Arc::new(ChainAudit::memory([1; 32], clock.clone()));
    let gk = Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[13; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(clock)
    .peer_trust(PeerTrust::Real)
    .audit(audit.clone())
    .origin(ORIGIN)
    .build()
    .unwrap();
    let user = gk
        .create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    let home: IpAddr = "198.51.100.31".parse().unwrap();
    let Login::SignedIn(si) = login(&gk, home, "", PW) else {
        panic!()
    };
    let session = session_of(&si);
    let v = Visit::new(home).cookie_header(Some(session.as_bytes()));
    let stage = gk
        .authorize(
            gk.authenticate(Inspected::new(), &v).unwrap(),
            &Rule::signed_in(),
        )
        .unwrap();
    let other = site(PeerTrust::Real);
    assert_eq!(
        other
            .gk
            .confirm_password(&stage, &v, PW)
            .unwrap_err()
            .reason(),
        LoginFailure::NotSignedIn
    );
    assert_eq!(
        other.gk.action_challenge(&stage, "x").unwrap_err().reason(),
        LoginFailure::NotSignedIn
    );
    assert!(gk.confirm_password(&stage, &v, "a wrong guess").is_err());
    let last = audit.records().pop().unwrap();
    println!("{last:?}");
    assert!(format!("{last:?}").contains("Denied"));
    let _ = gk
        .change_password(user, NEW, &Visit::new("192.0.2.40".parse().unwrap()))
        .unwrap();
    for i in 0..30 {
        let _ = login(&gk, crowd(i), "", "a wrong guess");
    }
    assert!(matches!(
        login(&gk, "192.0.2.41".parse().unwrap(), "", NEW),
        Login::SignedIn(_)
    ));
}

/// A session store that can't end sessions.
struct NoEndAll(MemorySessions);

impl SessionStore for NoEndAll {
    fn find(&self, d: &auth_gate::TokenDigest) -> Result<auth_gate::Found, StoreError> {
        self.0.find(d)
    }
    fn insert(
        &self,
        d: auth_gate::TokenDigest,
        r: auth_gate::SessionRecord,
    ) -> Result<(), StoreError> {
        self.0.insert(d, r)
    }
    fn update(
        &self,
        d: &auth_gate::TokenDigest,
        r: &auth_gate::SessionRecord,
    ) -> Result<bool, StoreError> {
        self.0.update(d, r)
    }
    fn end(
        &self,
        d: &auth_gate::TokenDigest,
        r: auth_gate::EndReason,
        at: UnixTime,
    ) -> Result<Option<auth_gate::SessionRecord>, StoreError> {
        self.0.end(d, r, at)
    }
    fn end_all(&self, _: UserId, _: auth_gate::EndReason, _: UnixTime) -> Result<u32, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn sessions_of(&self, u: UserId) -> Result<Vec<auth_gate::SessionInfo>, StoreError> {
        self.0.sessions_of(u)
    }
    fn use_once(&self, key: [u8; 32], until: UnixTime, now: UnixTime) -> Result<bool, StoreError> {
        self.0.use_once(key, until, now)
    }
}

/// The password changed but the sessions are still there: the audit says
/// so, and the error does too.
#[test]
fn a_password_change_with_sessions_left_is_audited() {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_800_000_000)));
    let audit = Arc::new(ChainAudit::memory([2; 32], clock.clone()));
    let gk = Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[14; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(clock)
    .sessions(Arc::new(NoEndAll(MemorySessions::new())))
    .peer_trust(PeerTrust::Real)
    .audit(audit.clone())
    .origin(ORIGIN)
    .build()
    .unwrap();
    let user = gk
        .create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    let here = Visit::new("198.51.100.32".parse().unwrap());
    assert!(matches!(
        gk.change_password(user, NEW, &here),
        Err(AuthError::SessionsLeft(_))
    ));
    let last = audit.records().pop().unwrap();
    let text = format!("{last:?}");
    assert_eq!(
        audit.actions().last().map(String::as_str),
        Some("auth.password.changed")
    );
    assert!(text.contains("sessions=left"), "{text}");
    assert!(matches!(
        login(&gk, "198.51.100.33".parse().unwrap(), "", NEW),
        Login::SignedIn(_)
    ));
}
