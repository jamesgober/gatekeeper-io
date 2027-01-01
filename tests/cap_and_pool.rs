//! The password-hash cap and web-net's Io pool together, over real
//! connections: a crowd of made-up addresses posts wrong passwords to a
//! sign-in route on the Io pool, while another Io route must keep
//! answering and somebody who signed in on this browser before must still
//! get in. One test at a time, since each loads the machine.

#![cfg(feature = "web-net")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crypt_io::kdf::Argon2Params;
use gatekeeper_io::{
    GateKeys, Gatekeeper, HashCap, Login, LoginFailure, LoginForm, PasswordPolicy, PeerTrust, Rule,
    Schema, Standing, web,
};
use serve_net::{Ingress, ListenerSpec, ProxySource, Server, TrustedProxies, Workers};
use web_net::{App, Context, WorkClass, get, post};

const SITE: &str = "https://example.com";
const PASSWORD: &str = "correct-horse-battery";

type Cx<'a> = Context<'a, gatekeeper_io::Identified>;

fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A gatekeeper whose password check takes a while, like a real one.
fn gatekeeper(cap: HashCap) -> Gatekeeper {
    let schema = Schema::builder("web").build().unwrap();
    let gk = Gatekeeper::builder(schema, GateKeys::derive(&[33; 32]).unwrap())
        .unwrap()
        .password_policy(
            PasswordPolicy::insecure_for_tests().params(Argon2Params::new(16 * 1024, 2, 1, 32)),
        )
        .peer_trust(PeerTrust::Real)
        .hash_cap(cap)
        .origin(SITE)
        .build()
        .unwrap();
    for i in 0..9 {
        gk.create_account(
            &format!("user{i}@example.com"),
            PASSWORD,
            Standing::Active,
            &[],
        )
        .unwrap();
    }
    gk
}

fn field<'a>(body: &'a [u8], name: &str) -> &'a str {
    let v = body
        .split(|b| *b == b'&')
        .find_map(|kv| kv.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
        .unwrap_or(b"");
    std::str::from_utf8(v).unwrap()
}

fn app(gk: &Gatekeeper) -> App<gatekeeper_io::Gatekeeper> {
    let (form_gk, login_gk) = (gk.clone(), gk.clone());
    gk.web_app()
        .host("example.com")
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
                let body = cx.body()?.to_vec();
                let visit = web::visit(cx.request(), &[]);
                let cleared = login_gk
                    .authorize(cx.identity().clone(), &Rule::guest_only())
                    .map_err(|_| web_net::Error::internal("test.authorize"))?;
                let login = login_gk.login(
                    &cleared,
                    &visit,
                    LoginForm {
                        identifier: field(&body, "identifier"),
                        password: field(&body, "password"),
                        csrf: field(&body, "csrf_token").as_bytes(),
                    },
                );
                match login {
                    Login::SignedIn(s) => {
                        for c in s.set_cookies() {
                            cx.set_header("set-cookie", c);
                        }
                        cx.redirect(303, "/")
                    }
                    Login::Failed(f) if f.reason() == LoginFailure::Busy => {
                        let wait = f.retry_after().unwrap_or(Duration::from_secs(1));
                        let secs = wait.as_millis().div_ceil(1000).to_string();
                        cx.set_header("retry-after", &secs);
                        cx.set_header("x-retry-ms", wait.as_millis().to_string());
                        cx.text(503, f.message())
                    }
                    Login::Failed(f) => cx.text(401, f.message()),
                    _ => cx.text(401, "more"),
                }
            })
            .allow(Rule::guest_only())
            .work(WorkClass::Io),
        )
        // An unrelated route on the same pool: a database read, say.
        .route(
            get("/other", |cx: &mut Cx<'_>| {
                std::thread::sleep(Duration::from_millis(5));
                cx.text(200, "other")
            })
            .public()
            .work(WorkClass::Io),
        )
        .build()
        .unwrap()
}

fn serve(app: App<Gatekeeper>, workers: u16) -> serve_net::Running {
    Server::builder()
        .listener(
            ListenerSpec::tcp("edge", "127.0.0.1:0").ingress(Ingress::Proxy(
                ProxySource::forwarded_for(TrustedProxies::loopback()).trust_scheme(true),
            )),
        )
        .workers(Workers::reactor(workers))
        .serve(app)
        .unwrap()
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

/// A browser at one client address: keeps cookies.
struct Browser {
    addr: SocketAddr,
    ip: String,
    cookies: Vec<(String, String)>,
}

impl Browser {
    fn new(addr: SocketAddr, ip: &str) -> Self {
        Self {
            addr,
            ip: ip.to_owned(),
            cookies: Vec::new(),
        }
    }

    fn send(&mut self, method: &str, path: &str, body: &str) -> Reply {
        let mut raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: {}\r\n\
             X-Forwarded-Proto: https\r\nConnection: close\r\n",
            self.ip
        );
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
        // A flood of short connections can run this machine out of socket
        // buffers for a moment (WinError 10055): wait and try again.
        let mut tries = 0;
        let mut s = loop {
            match TcpStream::connect(self.addr) {
                Ok(s) => break s,
                Err(e) if tries < 100 => {
                    tries += 1;
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("connect: {e}"),
            }
        };
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Reply {
                status: 0,
                head: String::new(),
                body: Vec::new(),
            };
        };
        let head = String::from_utf8_lossy(&got[..end]).into_owned();
        let status = head[9..12].parse().unwrap();
        let reply = Reply {
            status,
            head,
            body: got[end + 4..].to_vec(),
        };
        for l in reply.head.lines() {
            let Some((n, v)) = l.split_once(':') else {
                continue;
            };
            if !n.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let v = v.trim();
            let (cn, cv) = v.split(';').next().unwrap().split_once('=').unwrap();
            self.cookies.retain(|(k, _)| k != cn);
            if !cv.is_empty() && !v.contains("Max-Age=0") {
                self.cookies.push((cn.to_owned(), cv.to_owned()));
            }
        }
        reply
    }

    /// Loads the form and posts it.
    fn sign_in(&mut self, who: &str, password: &str) -> Reply {
        let form = self.send("GET", "/login", "");
        assert_eq!(form.status, 200, "{}", String::from_utf8_lossy(&form.body));
        let token = String::from_utf8(form.body).unwrap();
        self.send(
            "POST",
            "/login",
            &format!("identifier={who}&password={password}&csrf_token={token}"),
        )
    }

    /// Signs out here by forgetting the session, keeping the known-browser
    /// cookie.
    fn forget_session(&mut self) {
        self.cookies
            .retain(|(n, _)| n == gatekeeper_io::KNOWN_BROWSER_COOKIE);
    }
}

/// A made-up IPv4 address for try `n` of thread `t`.
fn made_up(t: u32, n: u32) -> String {
    let x = 0x0B00_0000 + t * 100_000 + n;
    std::net::Ipv4Addr::from(x).to_string()
}

#[derive(Default)]
struct Tally {
    tries: usize,
    busy: usize,
    longest: Duration,
}

impl Tally {
    fn add(&mut self, status: u16, took: Duration) {
        self.tries += 1;
        if status != 200 && status != 303 {
            self.busy += 1;
        }
        self.longest = self.longest.max(took);
    }
}

fn under_flood(cores: u16) {
    let _alone = alone();
    let cap = HashCap::new(cores);
    let gk = gatekeeper(cap);
    let threads = cap.threads();
    let server = serve(app(&gk), cores);
    let addr = server.local_addr().unwrap();

    // One hash, timed.
    let t = Instant::now();
    let mut honest = Browser::new(addr, "198.51.100.7");
    let first = honest.sign_in("user0@example.com", PASSWORD);
    assert_eq!(
        first.status,
        303,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    let one_hash = t.elapsed();
    honest.forget_session();
    // Five people who signed in on their own browsers before. One person
    // five times in two seconds would measure the account's first places
    // (two, one back a minute), not the flood.
    let mut people: Vec<(Browser, String)> = (4..9u32)
        .map(|i| {
            let mut b = Browser::new(addr, &format!("198.51.100.{}", 10 + i));
            let who = format!("user{i}@example.com");
            assert_eq!(b.sign_in(&who, PASSWORD).status, 303);
            b.forget_session();
            (b, who)
        })
        .collect();

    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new([0usize; 6]));
    let tries = Arc::new(AtomicUsize::new(0));
    let flood: Vec<_> = (0..50u32)
        .map(|t| {
            let (stop, seen, tries) = (stop.clone(), seen.clone(), tries.clone());
            std::thread::spawn(move || {
                let mut b = Browser::new(addr, &made_up(t, 0));
                let token = String::from_utf8(b.send("GET", "/login", "").body).unwrap();
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    b.ip = made_up(t, n);
                    let r = b.send(
                        "POST",
                        "/login",
                        &format!(
                            "identifier=user1@example.com&password=wrong{n}&csrf_token={token}"
                        ),
                    );
                    tries.fetch_add(1, Ordering::Relaxed);
                    let i = match r.status {
                        401 => 0,
                        503 if r.header("x-retry-ms").is_some() => 1,
                        503 => 2,
                        0 => 3,
                        303 => 4,
                        _ => 5,
                    };
                    if r.status == 503 {
                        assert!(r.header("retry-after").is_some(), "{}", r.head);
                    }
                    seen.lock().unwrap()[i] += 1;
                }
            })
        })
        .collect();
    std::thread::sleep(one_hash * 10 + Duration::from_millis(500));

    // The other Io route keeps answering.
    let mut other = Tally::default();
    let mut reader = Browser::new(addr, "203.0.113.9");
    for _ in 0..40 {
        let t = Instant::now();
        let r = reader.send("GET", "/other", "");
        other.add(r.status, t.elapsed());
        std::thread::sleep(Duration::from_millis(25));
    }

    // People who signed in on their browsers before get in, trying again
    // after the pause they are told.
    let mut known = Tally::default();
    let mut most_tries = 0;
    for (honest, who) in &mut people {
        let t = Instant::now();
        let mut n = 0;
        let r = loop {
            n += 1;
            let r = honest.sign_in(who, PASSWORD);
            if r.status != 503 || n == 3 {
                break r;
            }
            let ms: u64 = r.header("x-retry-ms").map_or(1000, |v| v.parse().unwrap());
            std::thread::sleep(Duration::from_millis(ms));
        };
        most_tries = most_tries.max(n);
        known.add(r.status, t.elapsed());
        honest.forget_session();
        std::thread::sleep(Duration::from_millis(200));
    }

    // A newcomer, for the record: among made-up addresses it counts as one.
    let mut newcomer = Tally::default();
    for i in 0..5 {
        let mut b = Browser::new(addr, &format!("192.0.2.{}", 10 + i));
        let t = Instant::now();
        let r = b.sign_in(&format!("user{}@example.com", 2 + i % 2), PASSWORD);
        newcomer.add(r.status, t.elapsed());
    }

    stop.store(true, Ordering::Relaxed);
    for f in flood {
        f.join().unwrap();
    }
    let seen = *seen.lock().unwrap();
    println!(
        "{cores} cores: one hash {one_hash:?}, cap threads {threads}, Io pool {}",
        threads + web_net::DEFAULT_IO_POOL.0
    );
    println!(
        "  flood: {} tries; 401 {}, 503 from the cap {}, 503 from the pool {}, no answer {}, 303 {}, other {}",
        tries.load(Ordering::Relaxed),
        seen[0],
        seen[1],
        seen[2],
        seen[3],
        seen[4],
        seen[5]
    );
    println!(
        "  other Io route: {} tries, {} not 200, longest {:?}",
        other.tries, other.busy, other.longest
    );
    println!(
        "  known browsers: {} sign-ins, {} not in, longest {:?}, at most {most_tries} tries",
        known.tries, known.busy, known.longest
    );
    println!(
        "  newcomers: {} sign-ins, {} not in, longest {:?}",
        newcomer.tries, newcomer.busy, newcomer.longest
    );
    assert_eq!(seen[3] + seen[4] + seen[5], 0, "{seen:?}");
    assert_eq!(other.busy, 0, "the other Io route must answer");
    assert!(
        other.longest < Duration::from_secs(1),
        "{:?}",
        other.longest
    );
    assert_eq!(known.busy, 0, "the known browsers must get in");
    drop(server);
}

#[test]
fn two_cores_a_flood_of_made_up_addresses() {
    under_flood(2);
}

#[test]
fn one_core_a_flood_of_made_up_addresses() {
    under_flood(1);
}

/// An Io pool too small for the cap is refused at the start, with a line
/// that says what to do.
#[test]
fn a_pool_too_small_for_the_cap_is_refused_at_the_start() {
    let gk = gatekeeper(HashCap::new(2));
    let needs = gk.auth().hash_cap().threads() + 1;
    let route = || {
        get("/other", |cx: &mut Cx<'_>| cx.text(200, "other"))
            .public()
            .work(WorkClass::Io)
    };
    let small = gk
        .web_app()
        .pool(WorkClass::Io, needs - 1, 64)
        .route(route())
        .build();
    let err = small.expect_err("refused");
    let text = format!("{err:?}");
    println!("{text}");
    assert!(text.contains("pool"), "{text}");
    assert!(
        gk.web_app().route(route()).build().is_ok(),
        "web_app's own size fits"
    );
    assert!(
        gk.web_app()
            .pool(WorkClass::Io, needs, 64)
            .route(route())
            .build()
            .is_ok()
    );
}
