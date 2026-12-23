//! Tests for the server-role accept loop. Go gets this behavior from
//! `quic.Listener.Accept`, which only returns completed handshakes.

use std::time::Duration;

use super::*;

fn endpoint(server: bool, me: &SelfSignedCert, peer: &SelfSignedCert) -> Endpoint {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    sock.set_nonblocking(true).expect("nonblocking");
    make_endpoint(&sock, me, &peer.fingerprint, server, &PeerConfig::default()).expect("endpoint")
}

fn new_cert() -> SelfSignedCert {
    cert::generate_self_signed_cert(cert::CERT_COMMON_NAME).expect("cert")
}

/// Runs the accept loop, lets `before` disturb the server, then connects the
/// real peer and expects the server to return that peer's connection.
async fn accepts_real_peer_after<F, Fut>(before: F)
where
    F: FnOnce(SocketAddr, SelfSignedCert) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (server_cert, client_cert) = (new_cert(), new_cert());
    let server = endpoint(true, &server_cert, &client_cert);
    let addr = server.local_addr().expect("server addr");
    let cancel = CancellationToken::new();
    let cfg = PeerConfig {
        handshake_timeout: Some(Duration::from_secs(5)),
        ..PeerConfig::default()
    };
    let accept = tokio::spawn({
        let (server, cancel) = (server.clone(), cancel.clone());
        async move { accept_quic(&server, &cancel, &cfg).await }
    });

    before(addr, server_cert.clone()).await;

    let client = endpoint(false, &client_cert, &server_cert);
    let dialed = dial_quic(
        &client,
        &client_cert,
        &server_cert.fingerprint,
        addr,
        &cancel,
        &cfg,
    )
    .await
    .expect("real peer connects");
    let accepted = accept.await.expect("join").expect("server accepts");
    assert_eq!(
        accepted.remote_address(),
        client.local_addr().expect("client addr")
    );
    drop(dialed);
}

/// A connection with the wrong certificate must not end the accept loop.
#[tokio::test(flavor = "multi_thread")]
async fn accept_survives_failed_handshake() {
    accepts_real_peer_after(|addr, server_cert| async move {
        let stranger_cert = new_cert();
        let stranger = endpoint(false, &stranger_cert, &server_cert);
        let config = quic_client_config(
            &stranger_cert,
            &server_cert.fingerprint,
            &PeerConfig::default(),
        )
        .expect("config");
        if let Ok(conn) = stranger
            .connect_with(config, addr, "127.0.0.1")
            .expect("connect")
            .await
        {
            // The client finishes before the server rejects its certificate.
            conn.closed().await;
        }
    })
    .await;
}

/// A connection that starts a handshake and goes silent must not hold up the
/// real peer.
#[tokio::test(flavor = "multi_thread")]
async fn accept_survives_stalled_handshake() {
    accepts_real_peer_after(|addr, server_cert| async move {
        // Forward the stranger's first flight and swallow every reply.
        let middle = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let stranger_cert = new_cert();
        let stranger = endpoint(false, &stranger_cert, &server_cert);
        let config = quic_client_config(
            &stranger_cert,
            &server_cert.fingerprint,
            &PeerConfig::default(),
        )
        .expect("config");
        let _pending = stranger
            .connect_with(config, middle.local_addr().expect("addr"), "127.0.0.1")
            .expect("connect");
        let mut buf = [0u8; 2048];
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(200), middle.recv_from(&mut buf)).await
        {
            middle.send_to(&buf[..n], addr).await.expect("forward");
        }
    })
    .await;
}
