//! Exercise the public libunftp integration and real curl transfers, not just LDAP calls.
mod common;

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use unftp_auth_ldap::LdapUserDetailProvider;
use unftp_core::auth::{UserDetail, UserDetailError};
use unftp_sbe_fs::Filesystem;

#[derive(Debug)]
struct FtpUser {
    home: PathBuf,
    enabled: bool,
}
impl fmt::Display for FtpUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LDAP fixture user")
    }
}
impl UserDetail for FtpUser {
    fn home(&self) -> Option<&Path> {
        Some(&self.home)
    }
    fn account_enabled(&self) -> bool {
        self.enabled
    }
}

struct Server {
    addr: std::net::SocketAddr,
    task: JoinHandle<()>,
    _root: tempfile::TempDir,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn server() -> Server {
    let root = tempfile::tempdir().unwrap();
    for user in ["alice", "bob"] {
        std::fs::create_dir(root.path().join(user)).unwrap();
        std::fs::write(root.path().join(user).join("hello.txt"), format!("private bytes for {user}\n")).unwrap();
    }
    let directory = common::directory();
    let mapping_root = root.path().to_owned();
    let provider = LdapUserDetailProvider::with_mapper(directory.clone(), ["description"], move |principal, entry| {
        // Application-owned mapping: an LDAP identity is not automatically an OS
        // path. This fixture only allows known child names under its storage root.
        let enabled = entry.values("description").is_some_and(|v| v.iter().any(|v| v == "ftp-enabled"));
        let home = match principal.username.as_str() {
            "alice" | "bob" => mapping_root.join(&principal.username),
            "disabled" => mapping_root.clone(),
            _ => return Err(UserDetailError::new("unknown fixture account")),
        };
        Ok(FtpUser { home, enabled })
    })
    .unwrap();
    let storage_root = root.path().to_owned();
    let server = libunftp::ServerBuilder::<Filesystem, unftp_core::auth::DefaultUser>::with_user_detail_provider(
        Box::new(move || Filesystem::new(storage_root.clone()).unwrap()),
        Arc::new(provider),
    )
    .active_passive_mode(libunftp::options::ActivePassiveMode::ActiveOnly)
    .authenticator(Arc::new(directory.authenticator()))
    .build()
    .unwrap();
    let server = Arc::new(server);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let server = server.clone();
            sessions.spawn(async move {
                let _ = server.service(stream).await;
            });
        }
    });
    Server { addr, task, _root: root }
}

async fn reply(stream: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(line.ends_with("\r\n"), "{line:?}");
    line
}

async fn login(server: &Server, user: &str, password: &str) -> String {
    let mut stream = BufReader::new(TcpStream::connect(server.addr).await.unwrap());
    assert!(reply(&mut stream).await.starts_with("220 "));
    stream.get_mut().write_all(format!("USER {user}\r\n").as_bytes()).await.unwrap();
    assert!(reply(&mut stream).await.starts_with("331 "));
    stream.get_mut().write_all(format!("PASS {password}\r\n").as_bytes()).await.unwrap();
    reply(&mut stream).await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires Docker LDAP fixture: make test-integration"]
async fn ftp_replies_cover_credentials_and_disabled_account_mapping() {
    let server = server().await;
    assert!(login(&server, "alice", "alice-password").await.starts_with("230 "));
    for (user, password) in [("alice", "wrong"), ("missing", "password"), ("disabled", "disabled-password")] {
        let line = login(&server, user, password).await;
        assert!(line.starts_with("530 "), "{user}: {line:?}");
    }
}

async fn curl(server: &Server, user: &str, password: &str, path: &str) -> std::process::Output {
    tokio::process::Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--verbose",
            "--noproxy",
            "*",
            "--max-time",
            "15",
            "--ftp-port",
            "127.0.0.1",
            "--user",
            &format!("{user}:{password}"),
            &format!("ftp://{}{path}", server.addr),
        ])
        .output()
        .await
        .expect("curl is required for the real-client scenario")
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires Docker LDAP fixture and curl: make test-integration"]
async fn curl_downloads_and_listing_obey_ldap_user_homes() {
    let server = server().await;
    for user in ["alice", "bob"] {
        let password = format!("{user}-password");
        let transfer = curl(&server, user, &password, "/hello.txt").await;
        assert!(transfer.status.success(), "{}", String::from_utf8_lossy(&transfer.stderr));
        assert_eq!(transfer.stdout, format!("private bytes for {user}\n").as_bytes());
        let listing = curl(&server, user, &password, "/").await;
        assert!(listing.status.success(), "{}", String::from_utf8_lossy(&listing.stderr));
        let listing = String::from_utf8(listing.stdout).unwrap();
        assert!(listing.contains("hello.txt"));
        assert!(!listing.contains(if user == "alice" { "bob" } else { "alice" }));
        let escape = curl(
            &server,
            user,
            &password,
            if user == "alice" {
                "/%2e%2e/bob/hello.txt"
            } else {
                "/%2e%2e/alice/hello.txt"
            },
        )
        .await;
        assert!(!escape.status.success());
        assert!(String::from_utf8_lossy(&escape.stderr).contains("550"));
    }
    for (user, password) in [("alice", "wrong"), ("disabled", "disabled-password")] {
        let rejected = curl(&server, user, password, "/hello.txt").await;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("530"));
    }
}
