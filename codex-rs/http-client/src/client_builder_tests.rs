use super::*;
use http::HeaderValue;
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;

#[tokio::test]
async fn custom_ca_fallback_preserves_builder_configuration() {
    let listener =
        std::net::TcpListener::bind(("127.0.0.1", 0)).expect("HTTP listener should bind");
    let address = listener
        .local_addr()
        .expect("HTTP listener should have an address");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("HTTP listener should accept");
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let bytes_read = stream.read(&mut chunk).expect("HTTP request should read");
            assert!(bytes_read > 0, "HTTP request should include headers");
            request.extend_from_slice(&chunk[..bytes_read]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("HTTP listener should write response");
        String::from_utf8(request).expect("HTTP request should be UTF-8")
    });
    let mut headers = HeaderMap::new();
    headers.insert("x-builder-test", HeaderValue::from_static("preserved"));
    let client = HttpClientBuilder::new()
        .default_headers(headers)
        .build_with_custom_ca_fallback_using(ProxyRouting::Direct, |_| {
            Err(BuildCustomCaTransportError::InvalidCaFile {
                source_env: "TEST_CA_ENV",
                path: PathBuf::from("invalid-test-ca.pem"),
                detail: "synthetic invalid CA".to_string(),
            })
        });

    let client = HttpClient {
        backend: HttpClientBackend::Direct(client),
    };

    let response = client
        .get(format!("http://{address}/fallback"))
        .send()
        .await
        .expect("fallback client should send request");
    assert!(response.status().is_success());
    let request = server.join().expect("HTTP listener should finish");
    assert!(
        request
            .lines()
            .any(|line| line.eq_ignore_ascii_case("x-builder-test: preserved"))
    );
}

/// A server cannot keep a connection reusable after the caller requests closure.
#[tokio::test]
async fn connection_close_prevents_reuse_when_server_ignores_it()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let url = format!("http://{}/", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await?);
        }
        // Deliberately ignore the request's Connection: close header.
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
        stream.write_all(response).await?;
        let mut byte = [0];
        let reused = tokio::select! {
            read = stream.read(&mut byte) => {
                if read? == 0 {
                    stream = listener.accept().await?.0;
                    false
                } else {
                    true
                }
            }
            accepted = listener.accept() => {
                stream = accepted?.0;
                false
            }
        };
        headers.clear();
        if reused {
            headers.push(byte[0]);
        }
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await?);
        }
        stream.write_all(response).await?;
        Ok::<bool, std::io::Error>(reused)
    });
    let client = HttpClientBuilder::new().build_direct()?;
    for _ in 0..2 {
        client
            .get(&url)
            .header(http::header::CONNECTION, HeaderValue::from_static("close"))
            .send()
            .await?
            .bytes()
            .await?;
    }
    assert!(
        !server.await??,
        "the server reused a connection marked closed"
    );
    Ok(())
}

/// The default client must reach TLS 1.3-only servers on macOS, where reqwest's own default
/// backend (Secure Transport) negotiates at most TLS 1.2. Switching the backend must not move that
/// traffic to HTTP/2, which the native backend did not negotiate.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn default_client_negotiates_tls13_on_macos() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::TcpListener;
    use std::thread;

    let (server, root_pem) = tls13_server_offering_http2()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let url = format!("https://{}/", listener.local_addr()?);
    let served = thread::spawn(move || serve_tls13_offering_http2(listener, server));

    let client = direct_client_trusting(&root_pem, |builder| builder)?;
    let response = client.get(&url).send().await?;

    assert!(response.status().is_success());
    assert_eq!(
        response.into_http_response().version(),
        http::Version::HTTP_11
    );
    assert_eq!(join(served)?.as_deref(), Some(b"http/1.1".as_slice()));
    Ok(())
}

/// Staying on HTTP/1.1 is a limit of the macOS stand-in for native TLS. Rustls chosen for its own
/// sake keeps negotiating HTTP/2 on every platform.
#[tokio::test]
async fn explicit_rustls_keeps_negotiating_http2() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::TcpListener;
    use std::thread;

    let (server, root_pem) = tls13_server_offering_http2()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let url = format!("https://{}/", listener.local_addr()?);
    let served = thread::spawn(move || serve_tls13_offering_http2(listener, server));

    let client = direct_client_trusting(&root_pem, HttpClientBuilder::with_rustls_tls)?;
    // The server does not speak HTTP/2, so the request itself fails. Only the negotiation matters.
    let _ = client.get(&url).send().await;

    assert_eq!(join(served)?.as_deref(), Some(b"h2".as_slice()));
    Ok(())
}

/// Only macOS needs a stand-in for its native backend, and the `CODEX_TLS_BACKEND` opt-out is
/// honored everywhere.
#[test]
fn native_request_selects_the_native_backend_on_every_platform() {
    assert_eq!(
        TlsBackend::for_native_request(/*native_requested*/ true),
        TlsBackend::Native
    );
    let platform_default = if cfg!(target_os = "macos") {
        TlsBackend::RustlsAsNative
    } else {
        TlsBackend::Native
    };
    assert_eq!(
        TlsBackend::for_native_request(/*native_requested*/ false),
        platform_default
    );
}

/// A TLS 1.3-only server that offers HTTP/2 and HTTP/1.1, so a client's choice is visible.
fn tls13_server_offering_http2()
-> Result<(Arc<rustls::ServerConfig>, String), Box<dyn std::error::Error>> {
    codex_utils_rustls_provider::ensure_rustls_crypto_provider();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])?;
    let mut server =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], signing_key.into())?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((Arc::new(server), cert.pem()))
}

/// A direct client that trusts `root_pem`. An explicit root skips the custom-CA environment
/// policy, so `SSL_CERT_FILE` cannot select rustls for a client meant to exercise the platform
/// default.
fn direct_client_trusting(
    root_pem: &str,
    configure: impl FnOnce(HttpClientBuilder) -> HttpClientBuilder,
) -> Result<HttpClient, Box<dyn std::error::Error>> {
    let mut builder = configure(HttpClientBuilder::new());
    builder.tls = HttpClientTlsConfig::default().with_root_certificate_pem(root_pem.as_bytes())?;
    let factory = HttpClientFactory::new(crate::OutboundProxyPolicy::ReqwestDefault);
    let client = builder.build_for_resolved_route(
        &factory,
        ClientRouteClass::Other,
        &OutboundProxyRoute::Direct,
    )?;
    Ok(HttpClient {
        backend: crate::client::HttpClientBackend::Direct(client),
    })
}

fn join<T>(
    served: std::thread::JoinHandle<Result<T, Box<dyn std::error::Error + Send + Sync>>>,
) -> Result<T, Box<dyn std::error::Error>> {
    Ok(served
        .join()
        .map_err(|_| "TLS test server panicked")?
        .map_err(|error| error.to_string())?)
}

/// Accepts one connection, completes the handshake, and reports the negotiated ALPN protocol. An
/// HTTP/1.1 client gets a response to one request; anything else is dropped, because the caller
/// only needs to see what was negotiated.
fn serve_tls13_offering_http2(
    listener: std::net::TcpListener,
    server: Arc<rustls::ServerConfig>,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
    use std::io::Read;
    use std::io::Write;
    use std::time::Duration;
    use std::time::Instant;

    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("no client reached the TLS 1.3 test server".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    };
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(server)?, stream);
    // The handshake runs on first use, so wait for the client's first bytes before reading what was
    // negotiated.
    let mut chunk = [0_u8; 1_024];
    let bytes_read = tls.read(&mut chunk)?;
    if bytes_read == 0 {
        return Err("client closed the connection before sending a request".into());
    }
    let alpn = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
    if alpn.as_deref() != Some(b"http/1.1".as_slice()) {
        return Ok(alpn);
    }
    let mut request = chunk[..bytes_read].to_vec();
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let bytes_read = tls.read(&mut chunk)?;
        if bytes_read == 0 {
            return Err("client closed the connection before sending headers".into());
        }
        request.extend_from_slice(&chunk[..bytes_read]);
    }
    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
    tls.flush()?;
    Ok(alpn)
}
