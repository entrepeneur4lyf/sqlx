use bytes::buf::Chain;
use bytes::Bytes;
use digest::{Digest, OutputSizeUser};
use generic_array::GenericArray;
use sha1::Sha1;
use sha2::Sha256;

use crate::connection::stream::MySqlStream;
use crate::error::Error;
use crate::protocol::auth::AuthPlugin;
use crate::protocol::Packet;

impl AuthPlugin {
    pub(super) async fn scramble(
        self,
        stream: &mut MySqlStream,
        password: &str,
        nonce: &Chain<Bytes, Bytes>,
    ) -> Result<Vec<u8>, Error> {
        match self {
            // https://mariadb.com/kb/en/caching_sha2_password-authentication-plugin/
            AuthPlugin::CachingSha2Password => Ok(scramble_sha256(password, nonce).to_vec()),

            AuthPlugin::MySqlNativePassword => Ok(scramble_sha1(password, nonce).to_vec()),

            // https://mariadb.com/kb/en/sha256_password-plugin/
            AuthPlugin::Sha256Password => encrypt_rsa(stream, 0x01, password, nonce).await,

            AuthPlugin::MySqlClearPassword => {
                let mut pw_bytes = password.as_bytes().to_owned();
                pw_bytes.push(0); // null terminate
                Ok(pw_bytes)
            }
        }
    }

    pub(super) async fn handle(
        self,
        stream: &mut MySqlStream,
        packet: Packet<Bytes>,
        password: &str,
        nonce: &Chain<Bytes, Bytes>,
    ) -> Result<bool, Error> {
        match self {
            AuthPlugin::CachingSha2Password if packet[0] == 0x01 => {
                match packet[1] {
                    // AUTH_OK
                    0x03 => Ok(true),

                    // AUTH_CONTINUE
                    0x04 => {
                        let payload = encrypt_rsa(stream, 0x02, password, nonce).await?;

                        stream.write_packet(&*payload)?;
                        stream.flush().await?;

                        Ok(false)
                    }

                    v => {
                        Err(err_protocol!("unexpected result from fast authentication 0x{:x} when expecting 0x03 (AUTH_OK) or 0x04 (AUTH_CONTINUE)", v))
                    }
                }
            }

            _ => Err(err_protocol!(
                "unexpected packet 0x{:02x} for auth plugin '{}' during authentication",
                packet[0],
                self.name()
            )),
        }
    }
}

fn scramble_sha1(
    password: &str,
    nonce: &Chain<Bytes, Bytes>,
) -> GenericArray<u8, <Sha1 as OutputSizeUser>::OutputSize> {
    // SHA1( password ) ^ SHA1( seed + SHA1( SHA1( password ) ) )
    // https://mariadb.com/kb/en/connection/#mysql_native_password-plugin

    let mut ctx = Sha1::new();

    ctx.update(password);

    let mut pw_hash = ctx.finalize_reset();

    ctx.update(pw_hash);

    let pw_hash_hash = ctx.finalize_reset();

    ctx.update(nonce.first_ref());
    ctx.update(nonce.last_ref());
    ctx.update(pw_hash_hash);

    let pw_seed_hash_hash = ctx.finalize();

    xor_eq(&mut pw_hash, &pw_seed_hash_hash);

    pw_hash
}

fn scramble_sha256(
    password: &str,
    nonce: &Chain<Bytes, Bytes>,
) -> GenericArray<u8, <Sha256 as OutputSizeUser>::OutputSize> {
    // XOR(SHA256(password), SHA256(seed, SHA256(SHA256(password))))
    // https://mariadb.com/kb/en/caching_sha2_password-authentication-plugin/#sha-2-encrypted-password
    let mut ctx = Sha256::new();

    ctx.update(password);

    let mut pw_hash = ctx.finalize_reset();

    ctx.update(pw_hash);

    let pw_hash_hash = ctx.finalize_reset();

    ctx.update(nonce.first_ref());
    ctx.update(nonce.last_ref());
    ctx.update(pw_hash_hash);

    let pw_seed_hash_hash = ctx.finalize();

    xor_eq(&mut pw_hash, &pw_seed_hash_hash);

    pw_hash
}

async fn encrypt_rsa<'s>(
    stream: &'s mut MySqlStream,
    _public_key_request_id: u8,
    password: &'s str,
    _nonce: &'s Chain<Bytes, Bytes>,
) -> Result<Vec<u8>, Error> {
    // https://mariadb.com/kb/en/caching_sha2_password-authentication-plugin/

    rsa_auth_response(stream.is_tls, password)
}

fn rsa_auth_response(is_tls: bool, password: &str) -> Result<Vec<u8>, Error> {
    if is_tls {
        // If in a TLS stream, send the password directly in clear text
        Ok(to_asciz(password))
    } else {
        Err(Error::Configuration(
            "RSA authentication is disabled; TLS is required".into(),
        ))
    }
}

// XOR(x, y)
// If len(y) < len(x), wrap around inside y
fn xor_eq(x: &mut [u8], y: &[u8]) {
    let y_len = y.len();

    for i in 0..x.len() {
        x[i] ^= y[i % y_len];
    }
}

fn to_asciz(s: &str) -> Vec<u8> {
    let mut z = String::with_capacity(s.len() + 1);
    z.push_str(s);
    z.push('\0');

    z.into_bytes()
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use bytes::{Buf, Bytes};
    use futures_util::task::noop_waker_ref;

    use super::{rsa_auth_response, AuthPlugin};
    use crate::collation::CharSet;
    use crate::connection::stream::MySqlStream;
    use crate::error::Error;
    use crate::io::ReadBuf;
    use crate::net::Socket;
    use crate::protocol::Packet;
    use crate::MySqlConnectOptions;

    struct RecordingSocket {
        writes: Arc<AtomicUsize>,
    }

    impl Socket for RecordingSocket {
        fn try_read(&mut self, _buf: &mut dyn ReadBuf) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            Ok(buf.len())
        }

        fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_write_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn non_tls_stream() -> (MySqlStream, Arc<AtomicUsize>) {
        let writes = Arc::new(AtomicUsize::new(0));
        let socket = RecordingSocket {
            writes: Arc::clone(&writes),
        };
        let charset = CharSet::utf8mb4;
        let stream = MySqlStream::with_socket(
            charset,
            charset.default_collation(),
            &MySqlConnectOptions::new(),
            Box::new(socket) as Box<dyn Socket>,
        );

        (stream, writes)
    }

    fn poll_ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = Box::pin(future);
        let mut context = Context::from_waker(noop_waker_ref());

        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("authentication future unexpectedly pending"),
        }
    }

    fn assert_tls_configuration_error(error: Error) {
        assert!(matches!(error, Error::Configuration(_)));
        assert_eq!(
            error.to_string(),
            "error with configuration: RSA authentication is disabled; TLS is required"
        );
    }

    #[test]
    fn rsa_auth_response_requires_tls() {
        let error = rsa_auth_response(false, "password").unwrap_err();

        assert_tls_configuration_error(error);
    }

    #[test]
    fn rsa_auth_response_returns_asciz_password_over_tls() {
        assert_eq!(rsa_auth_response(true, "password").unwrap(), b"password\0");
    }

    #[test]
    fn sha256_password_requires_tls_without_writing() {
        let (mut stream, writes) = non_tls_stream();
        let nonce = Bytes::from_static(b"first").chain(Bytes::from_static(b"second"));

        let error =
            poll_ready(AuthPlugin::Sha256Password.scramble(&mut stream, "password", &nonce))
                .unwrap_err();

        assert_tls_configuration_error(error);
        assert_eq!(writes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn caching_sha2_full_auth_requires_tls_without_writing() {
        let (mut stream, writes) = non_tls_stream();
        let nonce = Bytes::from_static(b"first").chain(Bytes::from_static(b"second"));
        let packet = Packet(Bytes::from_static(&[0x01, 0x04]));

        let error = poll_ready(AuthPlugin::CachingSha2Password.handle(
            &mut stream,
            packet,
            "password",
            &nonce,
        ))
        .unwrap_err();

        assert_tls_configuration_error(error);
        assert_eq!(writes.load(Ordering::Relaxed), 0);
    }
}
