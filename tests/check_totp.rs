//! `Gatekeeper::check_totp`: a fresh authenticator code from the signed-in
//! account, counted like a sign-in and audited.

use std::{net::IpAddr, sync::Arc, time::Duration};

use gatekeeper_io::*;

const PW: &str = "correct horse battery staple";
const ORIGIN: &str = "https://example.com";

struct Site {
    gk: Gatekeeper,
    clock: Arc<ManualClock>,
    audit: Arc<ChainAudit<RingSink>>,
}

fn site() -> Site {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_800_000_000)));
    let audit = Arc::new(ChainAudit::memory([3; 32], clock.clone()));
    let gk = Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[12; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(clock.clone())
    .audit(audit.clone())
    .origin(ORIGIN)
    .build()
    .unwrap();
    Site { gk, clock, audit }
}

fn peer() -> IpAddr {
    "198.51.100.30".parse().unwrap()
}

fn pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_owned()
}

fn get(cookies: &str) -> Visit<'_> {
    Visit::new(peer()).cookie_header((!cookies.is_empty()).then_some(cookies.as_bytes()))
}

fn post(cookies: &str) -> Visit<'_> {
    get(cookies)
        .method(b"POST")
        .fetch_site(Some(b"same-origin"))
        .origin(Some(ORIGIN.as_bytes()))
}

/// An account with a confirmed authenticator, signed in through both steps;
/// returns the session cookie and the secret.
fn signed_in(s: &Site) -> (String, auth_gate::TotpSecret) {
    let user =
        s.gk.create_account("admin@example.com", PW, Standing::Active, &[])
            .unwrap();
    let secret = s.gk.enroll_totp(user, Actor::System).unwrap();
    let code = auth_gate::totp_now(&secret, s.clock.now()).unwrap();
    assert!(s.gk.confirm_totp(user, &code, Actor::System).unwrap());
    s.clock.advance(Duration::from_secs(30));

    let guests = Rule::guest_only();
    let page =
        s.gk.authorize(
            s.gk.authenticate(Inspected::new(), &get("")).unwrap(),
            &guests,
        )
        .unwrap();
    let form = s.gk.login_form(&page, &get("")).unwrap();
    let pre = pair(form.set_cookie().unwrap());
    let v = post(&pre);
    let page =
        s.gk.authorize(s.gk.authenticate(Inspected::new(), &v).unwrap(), &guests)
            .unwrap();
    let Login::SecondFactor(second) = s.gk.login(
        &page,
        &v,
        LoginForm {
            identifier: "admin@example.com",
            password: PW,
            csrf: form.token().as_bytes(),
        },
    ) else {
        panic!("expected the code step")
    };
    let code = auth_gate::totp_now(&secret, s.clock.now()).unwrap();
    let Login::SignedIn(si) = s.gk.second_factor(
        &page,
        &v,
        CodeForm {
            challenge: second.challenge(),
            code: &code,
            csrf: form.token().as_bytes(),
        },
    ) else {
        panic!("sign-in failed")
    };
    s.clock.advance(Duration::from_secs(30));
    (pair(si.set_cookies().next().unwrap()), secret)
}

fn cleared(s: &Site, cookie: &str) -> Cleared {
    s.gk.authorize(
        s.gk.authenticate(Inspected::new(), &get(cookie)).unwrap(),
        &Rule::signed_in(),
    )
    .unwrap()
}

#[test]
fn a_fresh_code_passes_once_and_is_audited() {
    let s = site();
    let (cookie, secret) = signed_in(&s);
    let stage = cleared(&s, &cookie);
    let code = auth_gate::totp_now(&secret, s.clock.now()).unwrap();
    assert_eq!(s.gk.check_totp(&stage, &post(&cookie), &code), Ok(()));
    let again = s.gk.check_totp(&stage, &post(&cookie), &code).unwrap_err();
    assert_eq!(
        again.reason(),
        LoginFailure::Credentials(auth_gate::FailureReason::Replayed)
    );
    assert_eq!(again.message(), auth_gate::FAILURE_MESSAGE);
    let checks = s
        .audit
        .actions()
        .into_iter()
        .filter(|a| a == "auth.factor.totp.checked")
        .count();
    assert_eq!(checks, 2, "both checks audited");
}

#[test]
fn wrong_codes_lock_the_account() {
    let s = site();
    let (cookie, secret) = signed_in(&s);
    let stage = cleared(&s, &cookie);
    let right = auth_gate::totp_now(&secret, s.clock.now()).unwrap();
    let wrong = if right == "000000" {
        "111111"
    } else {
        "000000"
    };
    for _ in 0..LockoutPolicy::default().failures {
        let r = s.gk.check_totp(&stage, &post(&cookie), wrong).unwrap_err();
        assert_eq!(
            r.reason(),
            LoginFailure::Credentials(auth_gate::FailureReason::WrongCode)
        );
    }
    let r = s.gk.check_totp(&stage, &post(&cookie), &right).unwrap_err();
    assert_eq!(
        r.reason(),
        LoginFailure::Credentials(auth_gate::FailureReason::Locked)
    );
}

#[test]
fn a_guest_is_refused() {
    let s = site();
    let (_, secret) = signed_in(&s);
    let guest =
        s.gk.authorize(
            s.gk.authenticate(Inspected::new(), &get("")).unwrap(),
            &Rule::guest(),
        )
        .unwrap();
    let code = auth_gate::totp_now(&secret, s.clock.now()).unwrap();
    let r = s.gk.check_totp(&guest, &post(""), &code).unwrap_err();
    assert_eq!(r.reason(), LoginFailure::NotSignedIn);
}
