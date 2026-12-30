//! The known-browser cookie: set at sign-in, it lets the owner's browser in
//! while somebody else types wrong passwords for the account.

use std::{net::IpAddr, sync::Arc};

use gatekeeper_io::*;

const PW: &str = "correct horse battery staple";
const ORIGIN: &str = "https://example.com";

fn site(signals: Arc<MemorySignals>) -> Gatekeeper {
    Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[13; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(Arc::new(ManualClock::new(UnixTime::from_secs(
        1_800_000_000,
    ))))
    .signals(signals)
    .origin(ORIGIN)
    .build()
    .unwrap()
}

fn peer() -> IpAddr {
    "198.51.100.31".parse().unwrap()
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

/// One sign-in through the form, from a browser holding `cookies`.
fn login(gk: &Gatekeeper, cookies: &str, password: &str) -> Login {
    let guests = Rule::guest_only();
    let page = gk
        .authorize(
            gk.authenticate(Inspected::new(), &get(cookies)).unwrap(),
            &guests,
        )
        .unwrap();
    let form = gk.login_form(&page, &get(cookies)).unwrap();
    let pre = form.set_cookie().map(pair);
    let jar = match (&pre, cookies.is_empty()) {
        (Some(p), true) => p.clone(),
        (Some(p), false) => format!("{cookies}; {p}"),
        (None, _) => cookies.to_owned(),
    };
    let v = post(&jar);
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

#[test]
fn the_owners_browser_gets_in_while_a_stranger_guesses() {
    let signals = Arc::new(MemorySignals::new(10_000));
    let gk = site(signals.clone());
    gk.create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    let Login::SignedIn(si) = login(&gk, "", PW) else {
        panic!("first sign-in")
    };
    let known = si
        .set_cookies()
        .find(|c| c.starts_with(KNOWN_BROWSER_COOKIE))
        .map(pair)
        .expect("the known-browser cookie is set at sign-in");
    let set = si
        .set_cookies()
        .find(|c| c.starts_with(KNOWN_BROWSER_COOKIE))
        .unwrap();
    assert!(set.contains("HttpOnly") && set.contains("Secure"), "{set}");
    // A stranger, many wrong passwords.
    for _ in 0..60 {
        let _ = login(&gk, "", "a wrong guess");
    }
    assert!(signals.kinds().contains(&SignalKind::NameUnderPressure));
    // A new browser waits; the owner's browser gets in.
    let Login::Failed(f) = login(&gk, "", PW) else {
        panic!("a new browser waits for the ration")
    };
    assert_eq!(f.message(), auth_gate::FAILURE_MESSAGE);
    assert!(matches!(login(&gk, &known, PW), Login::SignedIn(_)));
}
