use futures::{SinkExt, StreamExt};
use ldap3_proto::LdapCodec;
use lmdb::{Database, Environment};
use rustls::ServerConfig;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
use tracing::error;

use super::handlers::handle_request;
use crate::audit;
use crate::config::Config;
use crate::tailscale::Tailscale;

#[allow(clippy::too_many_arguments)]
pub async fn handle_client(
    socket: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    addr: std::net::SocketAddr,
    env: Arc<Environment>,
    yubikey_db: Database,
    yubikey_validator: Arc<crate::yubikey::YubikeyValidator>,
    tailscale: Tailscale,
    config: Config,
    base_dn: String,
) {
    let mut stream = socket;
    let mut framed = Framed::new(&mut stream, LdapCodec::default());
    const MAX_REQUESTS: usize = 1000;
    let mut request_count = 0usize;
    loop {
        let msg: Option<Result<ldap3_proto::proto::LdapMsg, _>> = framed.next().await;
        if msg.is_none() {
            break;
        }
        let msg = msg.unwrap();
        request_count += 1;
        if request_count > MAX_REQUESTS {
            audit::ldap_connection_event(addr, "max requests exceeded");
            error!("Max requests per connection exceeded for {}", addr);
            break;
        }
        match msg {
            Ok(req) => {
                let env_c = env.clone();
                let yk_db_c = yubikey_db;
                let yk_val_c = yubikey_validator.clone();
                let ts_c = tailscale.clone();
                let base_dn_c = base_dn.clone();
                let peer = addr;
                let resp = handle_request(
                    env_c, yk_db_c, &yk_val_c, &base_dn_c, req, &ts_c, &config, peer,
                )
                .await;
                for msg in resp {
                    if let Err(e) = framed.send(msg).await {
                        error!("Failed to send response: {}", e);
                        return;
                    }
                }
            }
            Err(e) => {
                error!("Error decoding message: {}", e);
                break;
            }
        }
    }
}

pub struct LdapServer {
    state: crate::state::State,
}

impl crate::http::server::Server for LdapServer {
    fn from_state(state: crate::state::State) -> Self {
        Self { state }
    }

    fn spawn(
        self,
        _handle: tokio::runtime::Handle,
        certs: (
            Vec<rustls::pki_types::CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        ),
    ) -> anyhow::Result<()> {
        let cert_chain = certs.0;
        let key = certs.1;

        let tls_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .expect("invalid certs");

        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));
        let env_clone = self.state.env.clone();
        let yubikey_db_clone = self.state.yubikey_db;
        let yubikey_validator_clone = self.state.yubikey_validator.clone();
        let tailscale_clone = self.state.tailscale.clone();
        let config_clone = self.state.config.clone();
        let base_dn = self.state.config.base_dn.clone();

        std::thread::spawn(move || {
            let address = format!(":{}", self.state.config.ldap_port);
            let listener = self
                .state
                .ts_net
                .listen("tcp", &address)
                .expect("Failed to listen on LDAPS port");

            loop {
                match listener.accept() {
                    Ok(stream) => {
                        stream
                            .set_nonblocking(true)
                            .expect("Failed to set nonblocking on tsnet stream");

                        let peer_addr = match listener.get_remote_addr(stream.as_raw_fd()) {
                            Ok(addr) => addr,
                            Err(e) => {
                                error!(
                                    "Failed to get peer address for incoming LDAPS connection: {}",
                                    e
                                );
                                use std::net::Shutdown;
                                let _ = stream.shutdown(Shutdown::Both);
                                continue;
                            }
                        };

                        let env = env_clone.clone();
                        let yubikey_db = yubikey_db_clone;
                        let yubikey_validator = yubikey_validator_clone.clone();
                        let ts_api = tailscale_clone.clone();
                        let config = config_clone.clone();
                        let base_dn = base_dn.clone();
                        let tls_acceptor = tls_acceptor.clone();

                        std::thread::spawn(move || {
                            let rt = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .expect("Failed to build per-connection runtime");

                            rt.block_on(async move {
                                let stream = tokio::net::TcpStream::from_std(stream)
                                    .expect("Failed to convert to tokio stream");

                                let tls_stream = tls_acceptor
                                    .accept(stream)
                                    .await
                                    .expect("Failed to accept TLS connection");

                                handle_client(
                                    tls_stream,
                                    std::net::SocketAddr::new(peer_addr, 0),
                                    env.clone(),
                                    yubikey_db,
                                    yubikey_validator,
                                    ts_api,
                                    config,
                                    base_dn,
                                )
                                .await
                            });
                        });
                    }
                    Err(e) => {
                        error!("Failed to accept LDAPS connection: {}", e);
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                }
            }
        });

        Ok(())
    }
}
