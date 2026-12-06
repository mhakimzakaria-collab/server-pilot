//! Loopback-only development SSH server for reproducing UI flows without Docker or real servers.
//!
//! * Binds 127.0.0.1 only. Single user `devuser`; password from `DEVSSHD_PASSWORD` (test-only, required).
//! * Ed25519 host key persisted at `<state-dir>/devsshd_host_ed25519` so the pinned fingerprint is stable.
//! * `exec`: the dashboard metrics script gets canned /proc-style output (values vary per call so charts
//!   move); every other command gets `devsshd: <command>` with exit 0. Interactive shells echo input.
//! * Opt-in exec mode for Web Monitor integration tests: with `DEVSSHD_EXEC_BASH=<path to bash>` every
//!   non-dashboard exec request runs as `bash -c <command>` (Git Bash on Windows), so the real SSH channel
//!   carries the real command templates against synthetic log files. Loopback only; test use only.
//!
//! Usage: cargo run --example devsshd -- <port> <state-dir>
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct Dev {
    password: Arc<String>,
    bash: Option<Arc<String>>,
}

impl russh::server::Server for Dev {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

fn dashboard_output() -> String {
    let n = CALLS.fetch_add(1, Ordering::SeqCst);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let busy = 100 + (n * 37 % 60);
    format!(
        "@@hostname\ndevsshd\n@@os\nDevSSHD Test Linux 1.0\n@@kernel\n6.0.0-dev\n@@arch\nx86_64\n@@uptime\n{} 1.0\n@@loadavg\n0.{:02} 0.20 0.10 1/90 99\n@@cpus\n2\n\
@@stat1\ncpu  {} 0 100 800 0 0 0 0 0 0\n@@stat2\ncpu  {} 0 100 {} 0 0 0 0 0 0\n@@meminfo\nMemTotal: 2048000 kB\nMemFree: 512000 kB\nMemAvailable: {} kB\nSwapTotal: 1024000 kB\nSwapFree: 900000 kB\n\
@@df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 10000000 4200000 5800000 42% /\n@@net\n  eth0: {} 10 0 0 0 0 0 0 {} 20 0 0 0 0 0 0\n\
@@ip\n2: eth0    inet 10.99.0.5/24 brd 10.99.0.255 scope global eth0\n@@procstates\n      2 R\n     88 S\n@@top\n  PID USER %CPU %MEM COMMAND\n    1 root 0.0 0.1 init\n@@end\n",
        3600 + now % 100_000,
        n % 90,
        1000 + n * 50,
        1000 + n * 50 + busy,
        900 + 100,
        1_000_000 + (n % 7) * 30_000,
        1_000_000 + n * 250_000,
        2_000_000 + n * 90_000,
    )
}

impl russh::server::Handler for Dev {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "devuser" && password == self.password.as_str() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(&mut self, _channel: Channel<Msg>, reply: russh::server::ChannelOpenHandle, _session: &mut Session) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        session.channel_success(channel)?;
        if let (Some(bash), false) = (self.bash.clone(), cmd.contains("@@hostname")) {
            let handle = session.handle();
            tokio::spawn(async move {
                let out = tokio::process::Command::new(bash.as_str()).arg("-c").arg(&cmd).kill_on_drop(true).output().await;
                let (stdout, stderr, code) = match out {
                    Ok(o) => (o.stdout, o.stderr, o.status.code().unwrap_or(1) as u32),
                    Err(e) => (Vec::new(), format!("devsshd exec failed: {e}").into_bytes(), 127),
                };
                for chunk in stdout.chunks(32 * 1024) {
                    let _ = handle.data(channel, chunk.to_vec()).await;
                }
                if !stderr.is_empty() {
                    let _ = handle.extended_data(channel, 1, stderr).await;
                }
                let _ = handle.exit_status_request(channel, code).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            return Ok(());
        }
        let out = if cmd.contains("@@hostname") { dashboard_output() } else { format!("devsshd: {cmd}\n") };
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _c: u32,
        _r: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"devsshd interactive shell (echo)\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let echoed: Vec<u8> = data.iter().flat_map(|b| if *b == b'\r' { b"\r\n$ ".to_vec() } else { vec![*b] }).collect();
        session.data(channel, echoed)?;
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = args.get(1).and_then(|p| p.parse().ok()).unwrap_or(22299);
    let state = std::path::PathBuf::from(args.get(2).cloned().unwrap_or_else(|| ".".into()));
    let password = std::env::var("DEVSSHD_PASSWORD").expect("set DEVSSHD_PASSWORD (test-only value)");
    std::fs::create_dir_all(&state).unwrap();
    let key_path = state.join("devsshd_host_ed25519");
    let key = match russh::keys::load_secret_key(&key_path, None) {
        Ok(k) => k,
        Err(_) => {
            // Generate a throwaway host key with ssh-keygen (Git for Windows ships one).
            let git = r"C:\Program Files\Git\usr\bin\ssh-keygen.exe";
            let keygen = if std::path::Path::new(git).exists() { git } else { "ssh-keygen" };
            let ok = std::process::Command::new(keygen).args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key_path).status().expect("ssh-keygen");
            assert!(ok.success(), "ssh-keygen failed");
            russh::keys::load_secret_key(&key_path, None).expect("load generated key")
        }
    };
    let fp = key.public_key().fingerprint(russh::keys::HashAlg::Sha256);
    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(std::time::Duration::from_secs(3600)),
        auth_rejection_time: std::time::Duration::from_millis(300),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![key],
        ..Default::default()
    });
    let socket = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    println!("devsshd listening on 127.0.0.1:{port} host key {fp}");
    let bash = std::env::var("DEVSSHD_EXEC_BASH").ok().filter(|b| std::path::Path::new(b).exists()).map(Arc::new);
    if let Some(b) = &bash {
        println!("devsshd exec mode: commands run via {b}");
    }
    let mut dev = Dev { password: Arc::new(password), bash };
    dev.run_on_socket(config, &socket).await.unwrap();
}
