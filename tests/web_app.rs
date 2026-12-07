//! Sign-in through web-net's `App`, end to end: a guest loads the login
//! form, posts it, posts a form while signed in, and signs out. web-net
//! checks every POST's CSRF token before the handler runs, and the
//! gatekeeper checks it again inside; both must accept the same token, so
//! both must use the same binding.

#![cfg(feature = "web-net")]

use gatekeeper_io::{
    GateKeys, Gatekeeper, Login, LoginForm, PasswordPolicy, Rule, Schema, Standing, web,
};
use serve_net::{
    Scheme,
    testing::{TestReply, TestRequest},
};
use web_net::{App, Context, get, post};

const SITE: &str = "https://example.com";
const MASTER: [u8; 32] = [21; 32];

type Cx<'a> = Context<'a, gatekeeper_io::Identified>;

fn gatekeeper() -> Gatekeeper {
    let schema = Schema::builder("web").build().unwrap();
    let gk = Gatekeeper::builder(schema, GateKeys::derive(&MASTER).unwrap())
        .unwrap()
        .password_policy(PasswordPolicy::insecure_for_tests())
        .origin(SITE)
        .build()
        .unwrap();
    gk.create_account(
        "alice@example.com",
        "correct-horse-battery",
        Standing::Active,
        &[],
    )
    .unwrap();
    gk
}

/// The value of one field of a urlencoded body (tokens and the test's
/// values need no decoding).
fn field<'a>(body: &'a [u8], name: &str) -> &'a [u8] {
    body.split(|b| *b == b'&')
        .find_map(|kv| kv.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
        .unwrap_or(b"")
}

fn app(gk: &Gatekeeper) -> App<Gatekeeper> {
    let (form_gk, login_gk, page_gk, note_gk, out_gk) =
        (gk.clone(), gk.clone(), gk.clone(), gk.clone(), gk.clone());
    App::with_gate(gk.clone())
        .csrf(
            web_net::csrf_sec::Csrf::new(GateKeys::derive(&MASTER).unwrap().csrf_key()).unwrap(), // TEMP-0.13
        )
        .host("example.com")
        .sign_in("/login")
        .route(
            get("/login", move |cx: &mut Cx<'_>| {
                let visit = web::visit(cx.request(), &[]);
                let cleared = form_gk
                    .authorize(cx.identity().clone(), &Rule::guest_only())
                    .map_err(|_| web_net::Error::internal("test.authorize"))?;
                let form = form_gk
                    .login_form(&cleared, &visit)
                    .map_err(|_| web_net::Error::internal("test.form"))?;
                if let Some(c) = form.set_cookie() {
                    cx.set_header("set-cookie", c);
                }
                cx.text(200, form.token())
            })
            .allow(Rule::guest_only()),
        )
        .route(
            post("/login", move |cx: &mut Cx<'_>| {
                let body = cx.body()?;
                let visit = web::visit(cx.request(), &[]);
                let cleared = login_gk
                    .authorize(cx.identity().clone(), &Rule::guest_only())
                    .map_err(|_| web_net::Error::internal("test.authorize"))?;
                let login = login_gk.login(
                    &cleared,
                    &visit,
                    LoginForm {
                        identifier: std::str::from_utf8(field(body, "identifier")).unwrap(),
                        password: std::str::from_utf8(field(body, "password")).unwrap(),
                        csrf: field(body, "csrf_token"),
                    },
                );
                match login {
                    Login::SignedIn(s) => {
                        for c in s.set_cookies() {
                            cx.set_header("set-cookie", c);
                        }
                        cx.redirect(303, "/")
                    }
                    _ => cx.text(401, "sign-in failed"),
                }
            })
            .allow(Rule::guest_only()),
        )
        .route(
            get("/note", move |cx: &mut Cx<'_>| {
                let cleared = page_gk
                    .authorize(cx.identity().clone(), &Rule::signed_in())
                    .map_err(|_| web_net::Error::internal("test.authorize"))?;
                let token = page_gk
                    .csrf_token(&cleared)
                    .map_err(|_| web_net::Error::internal("test.token"))?;
                cx.text(200, &token)
            })
            .allow(Rule::signed_in()),
        )
        .route(
            post("/note", move |cx: &mut Cx<'_>| {
                let body = cx.body()?;
                let visit = web::visit(cx.request(), &[]);
                let cleared = note_gk
                    .authorize(cx.identity().clone(), &Rule::signed_in())
                    .map_err(|_| web_net::Error::internal("test.authorize"))?;
                match note_gk.check_csrf(&cleared, &visit, field(body, "csrf_token")) {
                    Ok(()) => cx.text(200, "saved"),
                    Err(_) => cx.text(403, "refused by the gatekeeper"),
                }
            })
            .allow(Rule::signed_in()),
        )
        .route(
            post("/logout", move |cx: &mut Cx<'_>| {
                let body = cx.body()?;
                let visit = web::visit(cx.request(), &[]);
                let cleared = out_gk
                    .authorize(cx.identity().clone(), &Rule::signed_in())
                    .map_err(|_| web_net::Error::internal("test.authorize"))?;
                match out_gk.logout(cleared, &visit, field(body, "csrf_token")) {
                    Ok(out) => {
                        if let Some(c) = out.set_cookie() {
                            cx.set_header("set-cookie", c);
                        }
                        cx.redirect(303, "/")
                    }
                    Err(_) => cx.text(403, "refused by the gatekeeper"),
                }
            })
            .allow(Rule::signed_in()),
        )
        .build()
        .unwrap()
}

/// A browser: keeps cookies, sends the site's origin on posts.
#[derive(Default)]
struct Browser {
    cookies: Vec<(String, String)>,
}

impl Browser {
    fn send(&mut self, app: &App<Gatekeeper>, method: &str, path: &str, body: &str) -> TestReply {
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: example.com\r\n");
        if !self.cookies.is_empty() {
            let line: Vec<String> = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect();
            raw.push_str(&format!("Cookie: {}\r\n", line.join("; ")));
        }
        if method == "POST" {
            raw.push_str(&format!(
                "Origin: {SITE}\r\nSec-Fetch-Site: same-origin\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        let reply = TestRequest::new(raw.as_bytes())
            .scheme(Scheme::Https)
            .send(app);
        for (name, value) in &reply.headers {
            if name != "set-cookie" {
                continue;
            }
            let value = std::str::from_utf8(value).unwrap();
            let pair = value.split(';').next().unwrap();
            let (n, v) = pair.split_once('=').unwrap();
            self.cookies.retain(|(k, _)| k != n);
            if !v.is_empty() && !value.contains("Max-Age=0") {
                self.cookies.push((n.to_owned(), v.to_owned()));
            }
        }
        reply
    }

    fn has(&self, name: &str) -> bool {
        self.cookies.iter().any(|(n, _)| n == name)
    }
}

#[test]
fn sign_in_post_and_sign_out_through_web_net() {
    let gk = gatekeeper();
    let app = app(&gk);
    let mut browser = Browser::default();

    // 1. A guest loads the login form: a token and the pre-session cookie it
    //    is bound to.
    let form = browser.send(&app, "GET", "/login", "");
    assert_eq!(form.status, 200);
    assert!(browser.has("__Host-pre"));
    let token = form.text().to_owned();

    // 2. The login form posts through web-net's CSRF check and the
    //    gatekeeper's: both accept the one token.
    let body =
        format!("identifier=alice@example.com&password=correct-horse-battery&csrf_token={token}");
    let signed_in = browser.send(&app, "POST", "/login", &body);
    assert_eq!(signed_in.status, 303, "{}", signed_in.text());
    assert!(browser.has("__Host-sid"));

    // 3. A signed-in form: the token is bound to the session on both layers.
    let page = browser.send(&app, "GET", "/note", "");
    assert_eq!(page.status, 200);
    let token = page.text().to_owned();
    let saved = browser.send(&app, "POST", "/note", &format!("csrf_token={token}"));
    assert_eq!((saved.status, saved.text()), (200, "saved"));

    // 4. Sign out; the session cookie is cleared and the session is gone.
    let out = browser.send(&app, "POST", "/logout", &format!("csrf_token={token}"));
    assert_eq!(out.status, 303, "{}", out.text());
    assert!(!browser.has("__Host-sid"));
    let after = browser.send(&app, "GET", "/note", "");
    assert_ne!(after.status, 200, "signed out");
}

#[test]
fn a_forged_login_token_stops_at_web_net() {
    let gk = gatekeeper();
    let app = app(&gk);
    let mut browser = Browser::default();
    let form = browser.send(&app, "GET", "/login", "");
    let mut token = form.text().to_owned();
    // Flip one character of the signature.
    let last = token.pop().unwrap();
    token.push(if last == 'A' { 'B' } else { 'A' });
    let body =
        format!("identifier=alice@example.com&password=correct-horse-battery&csrf_token={token}");
    let r = browser.send(&app, "POST", "/login", &body);
    assert_eq!(r.status, 403);
    assert!(!browser.has("__Host-sid"));
}
