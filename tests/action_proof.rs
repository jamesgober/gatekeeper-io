//! `Gatekeeper::check_passkey`: a passkey as proof for one dangerous action
//! by the signed-in account, bound to its session, and audited.

use std::{net::IpAddr, sync::Arc};

use crypt_io::{hash, sign::Ed25519SigningKey};
use gatekeeper_io::*;

const PW: &str = "correct horse battery staple";
const ORIGIN: &str = "https://example.com";
const ACTION: &str = "delete project 42";

struct Site {
    gk: Gatekeeper,
    audit: Arc<ChainAudit<RingSink>>,
    rp: RelyingParty,
    key: Ed25519SigningKey,
    cred: Vec<u8>,
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

fn client_json(kind: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
        b64(challenge)
    )
    .into_bytes()
}

fn site() -> Site {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_800_000_000)));
    let audit = Arc::new(ChainAudit::memory([4; 32], clock.clone()));
    let gk = Gatekeeper::builder(
        Schema::builder("admin").build().unwrap(),
        GateKeys::derive(&[14; 32]).unwrap(),
    )
    .unwrap()
    .password_policy(PasswordPolicy::insecure_for_tests())
    .clock(clock)
    .audit(audit.clone())
    .origin(ORIGIN)
    .build()
    .unwrap();
    let rp = RelyingParty::new("example.com", ORIGIN);
    let user = gk
        .create_account("owner@example.com", PW, Standing::Active, &[])
        .unwrap();
    let key = Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
    let cred = b"credential-7".to_vec();
    let reg = gk.auth().passkey_registration(user).unwrap();
    let mut ad = hash::sha256(b"example.com").to_vec();
    ad.push(0x01 | 0x04 | 0x40);
    ad.extend_from_slice(&0u32.to_be_bytes());
    ad.extend_from_slice(&[0; 16]);
    ad.extend_from_slice(&(cred.len() as u16).to_be_bytes());
    ad.extend_from_slice(&cred);
    // {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}
    ad.extend_from_slice(&[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]);
    ad.extend_from_slice(&key.public_key());
    let cd = client_json("webauthn.create", reg.as_bytes());
    gk.register_passkey(user, &rp, &cd, &ad, Actor::System)
        .unwrap();
    Site {
        gk,
        audit,
        rp,
        key,
        cred,
    }
}

fn peer() -> IpAddr {
    "198.51.100.32".parse().unwrap()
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

fn cleared(s: &Site, cookies: &str, rule: &Rule) -> Cleared {
    s.gk.authorize(
        s.gk.authenticate(Inspected::new(), &get(cookies)).unwrap(),
        rule,
    )
    .unwrap()
}

/// Signs in with the password; returns the session cookie.
fn signed_in(s: &Site) -> String {
    let guests = Rule::guest_only();
    let page = cleared(s, "", &guests);
    let form = s.gk.login_form(&page, &get("")).unwrap();
    let pre = pair(form.set_cookie().unwrap());
    let v = post(&pre);
    let page =
        s.gk.authorize(s.gk.authenticate(Inspected::new(), &v).unwrap(), &guests)
            .unwrap();
    let Login::SignedIn(si) = s.gk.login(
        &page,
        &v,
        LoginForm {
            identifier: "owner@example.com",
            password: PW,
            csrf: form.token().as_bytes(),
        },
    ) else {
        panic!("sign-in")
    };
    pair(si.set_cookies().next().unwrap())
}

fn prove(
    s: &Site,
    stage: &Cleared,
    cookie: &str,
    challenge: &[u8],
    action: &str,
    count: u32,
) -> Result<(), LoginFailed> {
    let mut ad = hash::sha256(b"example.com").to_vec();
    ad.push(0x01 | 0x04);
    ad.extend_from_slice(&count.to_be_bytes());
    let cd = client_json("webauthn.get", challenge);
    let mut signed = ad.clone();
    signed.extend_from_slice(&hash::sha256(&cd));
    let sig = s.key.sign(&signed);
    s.gk.check_passkey(
        stage,
        &post(cookie),
        &s.rp,
        action,
        Assertion {
            credential: &s.cred,
            client_data_json: &cd,
            authenticator_data: &ad,
            signature: &sig,
        },
    )
}

#[test]
fn a_signed_in_account_proves_one_action_and_it_is_audited() {
    let s = site();
    let cookie = signed_in(&s);
    let stage = cleared(&s, &cookie, &Rule::signed_in());
    let ch = s.gk.action_challenge(&stage, ACTION).unwrap();
    let refused = prove(&s, &stage, &cookie, ch.as_bytes(), "delete project 43", 1).unwrap_err();
    assert_eq!(
        refused.reason(),
        LoginFailure::Credentials(auth_gate::FailureReason::Passkey(
            auth_gate::PasskeyError::Challenge
        ))
    );
    assert_eq!(refused.message(), auth_gate::FAILURE_MESSAGE);
    assert_eq!(prove(&s, &stage, &cookie, ch.as_bytes(), ACTION, 1), Ok(()));
    let checks = s
        .audit
        .actions()
        .into_iter()
        .filter(|a| a == "auth.factor.passkey.checked")
        .count();
    assert_eq!(checks, 2, "the refusal and the proof");
}

#[test]
fn another_session_cannot_use_the_challenge() {
    let s = site();
    let one = signed_in(&s);
    let two = signed_in(&s);
    let first = cleared(&s, &one, &Rule::signed_in());
    let second = cleared(&s, &two, &Rule::signed_in());
    let ch = s.gk.action_challenge(&first, ACTION).unwrap();
    assert!(prove(&s, &second, &two, ch.as_bytes(), ACTION, 1).is_err());
    assert_eq!(prove(&s, &first, &one, ch.as_bytes(), ACTION, 2), Ok(()));
}

#[test]
fn a_guest_is_refused_before_anything_is_checked() {
    let s = site();
    let guest = cleared(&s, "", &Rule::guest_only());
    assert_eq!(
        s.gk.action_challenge(&guest, ACTION).unwrap_err().reason(),
        LoginFailure::NotSignedIn
    );
    let refused = prove(&s, &guest, "", &[0; 57], ACTION, 1).unwrap_err();
    assert_eq!(refused.reason(), LoginFailure::NotSignedIn);
    assert!(
        !s.audit
            .actions()
            .iter()
            .any(|a| a == "auth.factor.passkey.checked")
    );
}
