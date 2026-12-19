use homeberry_hub::Result;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};
use tokio_rustls::TlsConnector;

use super::{ConnectorConfig, config::decode_hex32};

const MAGIC: &[u8; 8] = b"PRLY0001";
const ROLE_HUB: u8 = 1;
const READY: u8 = 1;
const MATCHED: u8 = 2;
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const STREAM_LIFETIME: Duration = Duration::from_secs(600);
const MAX_BYTES_PER_DIRECTION: u64 = 128 * 1024 * 1024;

pub(super) fn build_relay_tls(cert_pem: Option<&str>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = cert_pem {
        let mut cursor = io::Cursor::new(pem.as_bytes());
        for cert in CertificateDer::pem_reader_iter(&mut cursor) {
            roots.add(cert?)?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(Arc::new(
        ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

async fn forward_bidirectional<A, B>(a: &mut A, b: &mut B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        mut r: R,
        mut w: W,
        activity: watch::Sender<Instant>,
    ) -> Result<()> {
        let mut buf = [0u8; 16384];
        let mut total = 0u64;
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                let _ = w.shutdown().await;
                return Ok(());
            }
            total += n as u64;
            if total > MAX_BYTES_PER_DIRECTION {
                return Err("relay stream byte limit reached".into());
            }
            activity.send_replace(Instant::now());
            w.write_all(&buf[..n]).await?;
            activity.send_replace(Instant::now());
        }
    }

    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (activity, mut updates) = watch::channel(Instant::now());
    let copying = async {
        tokio::try_join!(
            pump(ar, bw, activity.clone()),
            pump(br, aw, activity.clone())
        )?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };
    let idle = async {
        loop {
            tokio::time::timeout(STREAM_IDLE_TIMEOUT, updates.changed())
                .await
                .map_err(|_| io::Error::other("relay stream idle timeout"))?
                .map_err(|_| io::Error::other("relay stream closed"))?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        res = copying => res,
        res = idle => { res?; Ok(()) }
        _ = tokio::time::sleep(STREAM_LIFETIME) => Err("relay stream lifetime reached".into()),
    }
}

pub(super) async fn connect_one_worker(
    cfg: &ConnectorConfig,
    tls: Arc<ClientConfig>,
    local_target: SocketAddr,
    active_workers: &AtomicUsize,
    last_error: &Mutex<Option<String>>,
) -> bool {
    let Ok(route_bytes) = decode_hex32(&cfg.route) else {
        return false;
    };
    let Ok(token_bytes) = decode_hex32(&cfg.hub_token) else {
        return false;
    };
    let Ok(server_name) = ServerName::try_from(cfg.server_name.clone()) else {
        return false;
    };

    let open_res = tokio::time::timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(&cfg.relay).await?;
        let mut stream = TlsConnector::from(tls).connect(server_name, tcp).await?;
        let mut header = Vec::with_capacity(73);
        header.extend_from_slice(MAGIC);
        header.push(ROLE_HUB);
        header.extend_from_slice(&route_bytes);
        header.extend_from_slice(&token_bytes);
        stream.write_all(&header).await?;
        if stream.read_u8().await? != READY {
            return Err(io::Error::other("relay rejected registration").into());
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(stream)
    })
    .await;

    let mut stream = match open_res {
        Ok(Ok(s)) => {
            if let Ok(mut guard) = last_error.lock() {
                *guard = None;
            }
            s
        }
        Ok(Err(err)) => {
            if let Ok(mut guard) = last_error.lock() {
                *guard = Some(format!("Relay connection failed: {err}"));
            }
            return false;
        }
        Err(_) => {
            if let Ok(mut guard) = last_error.lock() {
                *guard = Some("Timed out connecting to relay.".to_owned());
            }
            return false;
        }
    };

    struct ActiveGuard<'a>(&'a AtomicUsize);
    impl Drop for ActiveGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    active_workers.fetch_add(1, Ordering::SeqCst);
    let _guard = ActiveGuard(active_workers);

    let matched = matches!(
        tokio::time::timeout(Duration::from_secs(35), stream.read_u8()).await,
        Ok(Ok(MATCHED))
    );
    if !matched {
        return false;
    }

    let Ok(Ok(mut local)) =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(local_target)).await
    else {
        return false;
    };
    if stream.write_u8(READY).await.is_err() {
        return false;
    }
    let _ = forward_bidirectional(&mut stream, &mut local).await;
    true
}
