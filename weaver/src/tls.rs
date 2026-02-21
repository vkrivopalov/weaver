//! TLS support for weaver using OpenSSL.
//!
//! This module provides server-side TLS capabilities using OpenSSL with
//! tarantool's fiber-cooperative I/O via `coio_wait`.
//!
//! # Example
//!
//! ```ignore
//! use weaver::tls::TlsConfig;
//! use weaver::server::{Server, ServerConfigBuilder, BindParams};
//!
//! let tls = TlsConfig::new("server.crt", "server.key");
//!
//! let server = Server::new(
//!     ServerConfigBuilder::default()
//!         .bind(BindParams { host: "0.0.0.0".into(), port: 8443 })
//!         .tls(Some(tls))
//!         .build()
//!         .unwrap(),
//! );
//! ```

use openssl::ssl::{self, SslAcceptor, SslFiletype, SslMethod, SslVerifyMode};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::X509;
use std::cell::RefCell;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use tarantool::coio::coio_wait;
use tarantool::ffi::tarantool as ffi;
use thiserror::Error;
extern crate libc;

/// Errors that can occur during TLS operations.
#[derive(Error, Debug)]
pub enum TlsError {
    /// OpenSSL error.
    #[error("OpenSSL error: {0}")]
    Ssl(#[from] openssl::error::ErrorStack),

    /// TLS handshake failed.
    #[error("TLS handshake failed: {0}")]
    Handshake(String),

    /// Certificate file error.
    #[error("certificate file error '{0}': {1}")]
    CertFile(PathBuf, io::Error),

    /// Private key file error.
    #[error("key file error '{0}': {1}")]
    KeyFile(PathBuf, io::Error),

    /// CA certificate file error.
    #[error("CA file error '{0}': {1}")]
    CaFile(PathBuf, io::Error),

    /// Password file error.
    #[error("password file error '{0}': {1}")]
    PasswordFile(PathBuf, io::Error),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Stream already closed.
    #[error("stream already closed")]
    Closed,
}

/// TLS configuration for the server.
#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    /// Path to the certificate file (PEM format).
    pub cert_file: PathBuf,
    /// Path to the private key file (PEM format).
    pub key_file: PathBuf,
    /// Optional path to CA certificate for client verification (mTLS).
    pub ca_file: Option<PathBuf>,
    /// Optional path to password file for encrypted private key.
    pub password_file: Option<PathBuf>,
}

impl TlsConfig {
    /// Create a new TLS configuration with certificate and key paths.
    pub fn new(cert_file: impl Into<PathBuf>, key_file: impl Into<PathBuf>) -> Self {
        Self {
            cert_file: cert_file.into(),
            key_file: key_file.into(),
            ca_file: None,
            password_file: None,
        }
    }

    /// Add CA certificate for client certificate verification (mTLS).
    pub fn with_ca(mut self, ca_file: impl Into<PathBuf>) -> Self {
        self.ca_file = Some(ca_file.into());
        self
    }

    /// Add password file for encrypted private key.
    pub fn with_password_file(mut self, password_file: impl Into<PathBuf>) -> Self {
        self.password_file = Some(password_file.into());
        self
    }
}

/// Server-side TLS acceptor.
///
/// Wraps OpenSSL's `SslAcceptor` and provides fiber-cooperative TLS handshake.
#[derive(Clone)]
pub struct TlsAcceptor {
    inner: Rc<SslAcceptor>,
}

impl TlsAcceptor {
    /// Create a new TLS acceptor from configuration.
    pub fn new(config: &TlsConfig) -> Result<Self, TlsError> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;

        // Load private key (with optional password)
        if let Some(ref password_file) = config.password_file {
            let password = fs::read_to_string(password_file)
                .map_err(|e| TlsError::PasswordFile(password_file.clone(), e))?;
            let password = password.trim();

            // Read the key file and decrypt it
            let key_pem = fs::read(&config.key_file)
                .map_err(|e| TlsError::KeyFile(config.key_file.clone(), e))?;
            let pkey =
                openssl::pkey::PKey::private_key_from_pem_passphrase(&key_pem, password.as_bytes())
                    .map_err(|_| {
                        TlsError::KeyFile(
                            config.key_file.clone(),
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid private key or wrong password",
                            ),
                        )
                    })?;
            builder.set_private_key(&pkey)?;
        } else {
            builder
                .set_private_key_file(&config.key_file, SslFiletype::PEM)
                .map_err(|_| {
                    TlsError::KeyFile(
                        config.key_file.clone(),
                        io::Error::new(io::ErrorKind::InvalidData, "invalid private key"),
                    )
                })?;
        }

        // Load certificate chain
        builder
            .set_certificate_chain_file(&config.cert_file)
            .map_err(|_| {
                TlsError::CertFile(
                    config.cert_file.clone(),
                    io::Error::new(io::ErrorKind::InvalidData, "invalid certificate"),
                )
            })?;

        // Check that private key matches certificate
        builder.check_private_key().map_err(|_| {
            TlsError::KeyFile(
                config.key_file.clone(),
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "private key does not match certificate",
                ),
            )
        })?;

        // Optional: Load CA certificate for client verification (mTLS)
        if let Some(ref ca_file) = config.ca_file {
            let pem = fs::read(ca_file).map_err(|e| TlsError::CaFile(ca_file.clone(), e))?;
            let certs = X509::stack_from_pem(&pem)?;

            let mut store_builder = X509StoreBuilder::new()?;
            for cert in certs {
                store_builder.add_cert(cert)?;
            }
            builder.set_verify_cert_store(store_builder.build())?;

            // Require client certificate
            let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
            builder.set_verify(mode);
        }

        Ok(Self {
            inner: Rc::new(builder.build()),
        })
    }

    /// Perform TLS handshake on an accepted TCP connection.
    ///
    /// This uses fiber-cooperative I/O via `coio_wait` to yield while
    /// waiting for socket readiness during the handshake.
    ///
    /// # Arguments
    /// * `fd` - The raw file descriptor of the accepted TCP connection
    pub fn accept(&self, fd: RawFd) -> Result<TlsStream, TlsError> {
        // Create the underlying stream wrapper
        let sync_stream = SyncFdStream::new(fd);

        // Start the handshake using SslAcceptor::accept
        // This returns Result<SslStream, HandshakeError>
        let mut handshake_result = self.inner.accept(sync_stream);

        // Complete handshake with fiber-cooperative waiting
        loop {
            match handshake_result {
                Ok(ssl_stream) => {
                    return Ok(TlsStream {
                        inner: Rc::new(RefCell::new(ssl_stream)),
                        fd,
                    });
                }
                Err(ssl::HandshakeError::WouldBlock(mid)) => {
                    // Determine which I/O operation SSL wants
                    let event = if mid.error().code() == ssl::ErrorCode::WANT_READ {
                        ffi::CoIOFlags::READ
                    } else {
                        ffi::CoIOFlags::WRITE
                    };

                    // Wait for fd readiness (this yields the fiber)
                    coio_wait(fd, event, f64::MAX).map_err(TlsError::Io)?;

                    // Continue handshake
                    handshake_result = mid.handshake();
                }
                Err(ssl::HandshakeError::SetupFailure(e)) => {
                    return Err(TlsError::Ssl(e));
                }
                Err(ssl::HandshakeError::Failure(mid)) => {
                    let err = mid.error();
                    return Err(TlsError::Handshake(format!(
                        "SSL handshake failed: {:?}",
                        err
                    )));
                }
            }
        }
    }

    /// Returns "TLS" or "mTLS (mutual TLS)" depending on configuration.
    pub fn kind(&self) -> &'static str {
        if self
            .inner
            .context()
            .verify_mode()
            .contains(SslVerifyMode::PEER)
        {
            "mTLS (mutual TLS)"
        } else {
            "TLS"
        }
    }
}

/// A synchronous stream wrapper over a raw file descriptor.
///
/// Implements `std::io::Read` and `std::io::Write` using non-blocking I/O
/// with fiber-cooperative waiting via `coio_wait`.
struct SyncFdStream {
    fd: RawFd,
}

impl SyncFdStream {
    fn new(fd: RawFd) -> Self {
        Self { fd }
    }
}

impl Read for SyncFdStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let result =
                unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };

            if result >= 0 {
                return Ok(result as usize);
            }

            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock {
                return Err(err);
            }

            // Wait for fd to be readable (yields the fiber)
            coio_wait(self.fd, ffi::CoIOFlags::READ, f64::MAX)?;
        }
    }
}

impl Write for SyncFdStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let result =
                unsafe { libc::write(self.fd, buf.as_ptr() as *const libc::c_void, buf.len()) };

            if result >= 0 {
                return Ok(result as usize);
            }

            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock {
                return Err(err);
            }

            // Wait for fd to be writable (yields the fiber)
            coio_wait(self.fd, ffi::CoIOFlags::WRITE, f64::MAX)?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // TCP streams don't buffer, nothing to flush
        Ok(())
    }
}

/// A TLS stream wrapping OpenSSL's SslStream.
///
/// Implements async I/O traits for integration with hyper.
#[derive(Clone)]
pub struct TlsStream {
    inner: Rc<RefCell<ssl::SslStream<SyncFdStream>>>,
    fd: RawFd,
}

impl TlsStream {
    /// Close the underlying connection.
    pub fn close(&self) -> io::Result<()> {
        // Attempt SSL shutdown
        let _ = self.inner.borrow_mut().shutdown();
        // Close the socket
        let rc = unsafe { ffi::coio_close(self.fd) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Implement futures_io::AsyncRead for TlsStream.
///
/// Note: In the tarantool fiber model, the underlying sync I/O operations
/// (read/write with coio_wait) will yield the fiber when they would block.
/// This means we can implement async traits by simply calling the sync methods,
/// as the "blocking" is actually fiber-cooperative yielding.
impl futures_io::AsyncRead for TlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        // The read operation may yield the fiber via coio_wait inside SyncFdStream,
        // but from our perspective it completes synchronously (after yielding).
        let result = self.inner.borrow_mut().read(buf);
        Poll::Ready(result)
    }
}

impl futures_io::AsyncWrite for TlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.inner.borrow_mut().write(buf);
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.inner.borrow_mut().flush();
        Poll::Ready(result)
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.close())
    }
}
