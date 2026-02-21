use std::{
    collections::HashMap,
    convert::TryFrom,
    future::Future,
    net::TcpListener as StdTcpListener,
    ops::{Deref, DerefMut},
    os::unix::io::IntoRawFd,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use derive_builder::Builder;
use hyper::{
    body::{Body as HttpBody, Bytes, Frame, Incoming},
    service::service_fn,
    Request as HyperRequest, Response as HyperResponse,
};
use log::{debug, error, info, trace};
use matchit::Router;
use tarantool::{
    fiber::{self},
    network::tcp::{listener::TcpListener, stream::TcpStream},
};

use crate::{
    runtime::{TarantoolAsyncIO, TarantoolHyperExecutor},
    utils::SmallMap,
};
#[cfg(feature = "tls")]
use crate::{
    runtime::TarantoolTlsIO,
    tls::{TlsAcceptor, TlsConfig},
};
#[cfg(feature = "tls")]
use tarantool::coio::CoIOListener;
#[cfg(feature = "tls")]
use tarantool::ffi::tarantool as ffi;
use http::StatusCode;

#[derive(Debug, Clone, Builder, Default)]
pub struct ServerConfig {
    #[builder(default)]
    pub bind: BindParams,
    /// Server name, used for logging and fiber name.
    /// If not provided, default name with host and port will be used.
    #[builder(default)]
    pub name: Option<String>,
    /// Optional TLS configuration. If set, server uses HTTPS.
    #[cfg(feature = "tls")]
    #[builder(default)]
    pub tls: Option<TlsConfig>,
}

#[derive(Debug, Clone, Builder)]
pub struct BindParams {
    pub host: String,
    pub port: u16,
}

impl Default for BindParams {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8000,
        }
    }
}

#[derive(Default, Clone)]
pub struct Server {
    cfg: ServerConfig,
    name: String,
    router: InnerRouter,
}

impl Server {
    pub fn new(cfg: ServerConfig) -> Self {
        let name = cfg
            .name
            .clone()
            .unwrap_or_else(|| format!("weaver_http_server_{}_{}", cfg.bind.host, cfg.bind.port));
        Self {
            cfg,
            name,
            router: Router::new(),
        }
    }

    /// Register new handler for given route.
    /// If route is already registered(both method and path are occupied), error would be returned.
    pub fn route(
        &mut self,
        route: Route,
        handler: impl Into<SharedRequestHandler>,
    ) -> Result<&mut Self, Error> {
        let handler = handler.into();
        let mut bucket = self.router.remove(&route.path).unwrap_or_default();
        let existing = bucket.insert(route.method.clone(), handler);

        if existing.is_some() {
            return Err(Error::RouteOccupied {
                path: route.path,
                method: route.method,
            });
        }

        self.router
            .insert(&route.path, bucket)
            .map_err(|err| Error::InvalidPath {
                path: route.path.clone(),
                error: err,
            })?;

        debug!(ctx = self.log_ctx(); "registering handler for path: {route:?}");

        Ok(self)
    }

    pub fn defer(self) -> Result<(), Error> {
        self.into_fiber()?
            .defer_non_joinable()
            .map_err(|err| Error::InitFailed(format!("failed to create main fiber: {err}")))?;

        Ok(())
    }

    /// Convert the server into a fiber that runs the main accept loop.
    ///
    /// Returns a `Result` because TLS configuration is validated at this point.
    pub fn into_fiber(
        self,
    ) -> Result<fiber::Builder<impl FnOnce() -> std::result::Result<(), Error>>, Error> {
        let bind = self.cfg.bind.clone();
        let fiber_name = self.name;

        // Build TLS acceptor if configured
        #[cfg(feature = "tls")]
        let tls_acceptor = match &self.cfg.tls {
            Some(tls_config) => Some(
                TlsAcceptor::new(tls_config)
                    .map_err(|e| Error::TlsError(format!("TLS setup failed: {e}")))?,
            ),
            None => None,
        };

        let processor = ServerProcessor {
            state: Rc::new(ServerState {
                router: self.router,
                server_name: fiber_name.clone(),
            }),
            #[cfg(feature = "tls")]
            tls_acceptor,
        };

        #[cfg(feature = "tls")]
        let protocol = if processor.tls_acceptor.is_some() {
            "https"
        } else {
            "http"
        };
        #[cfg(not(feature = "tls"))]
        let protocol = "http";

        #[cfg(feature = "tls")]
        let is_tls = processor.tls_acceptor.is_some();
        #[cfg(not(feature = "tls"))]
        let is_tls = false;

        Ok(fiber::Builder::new()
            .name(&fiber_name)
            .func_async(async move {
                if is_tls {
                    // TLS mode: use CoIOListener for access to raw fd
                    #[cfg(feature = "tls")]
                    {
                        Self::run_tls_accept_loop(processor, bind, &fiber_name, protocol).await
                    }
                    #[cfg(not(feature = "tls"))]
                    unreachable!()
                } else {
                    // Plain HTTP mode: use async TcpListener
                    Self::run_http_accept_loop(processor, bind, &fiber_name, protocol).await
                }
            }))
    }

    /// Run the accept loop for plain HTTP connections.
    async fn run_http_accept_loop(
        processor: ServerProcessor,
        bind: BindParams,
        fiber_name: &str,
        protocol: &str,
    ) -> Result<(), Error> {
        let listener = TcpListener::bind(&bind.host, bind.port).map_err(|err| {
            Error::InitFailed(format!("failed to bind to needed address: {err}"))
        })?;
        info!(
            "Server listening on {protocol}://{}:{}",
            bind.host, bind.port
        );

        loop {
            let stream = listener
                .accept()
                .await
                .map_err(|err| Error::ConnectionError(err.to_string()))?;

            debug!("Server accepted new connection");
            let processor = processor.clone();
            let name = fiber_name.to_string();
            fiber::Builder::new()
                .name(&name)
                .func_async(async move {
                    if let Err(err) = processor.process_http_stream(stream).await {
                        error!("Failure during connection processing: {err}")
                    }
                })
                .defer_non_joinable()
                .map_err(|err| {
                    Error::ConnectionError(format!(
                        "unable to spawn fiber for connection handle: {err}"
                    ))
                })?;
        }
    }

    /// Run the accept loop for TLS connections.
    #[cfg(feature = "tls")]
    async fn run_tls_accept_loop(
        processor: ServerProcessor,
        bind: BindParams,
        fiber_name: &str,
        protocol: &str,
    ) -> Result<(), Error> {
        // Use std TcpListener wrapped in CoIOListener to get access to raw fd
        let addr = format!("{}:{}", bind.host, bind.port);
        let std_listener = StdTcpListener::bind(&addr).map_err(|err| {
            Error::InitFailed(format!("failed to bind to {addr}: {err}"))
        })?;
        let coio_listener = CoIOListener::try_from(std_listener).map_err(|err| {
            Error::InitFailed(format!("failed to create CoIO listener: {err}"))
        })?;

        info!(
            "Server listening on {protocol}://{}:{}",
            bind.host, bind.port
        );

        loop {
            // Accept connection - this yields the fiber when waiting
            let coio_stream = coio_listener.accept().map_err(|err| {
                Error::ConnectionError(format!("accept failed: {err}"))
            })?;

            // Extract the raw fd (this consumes CoIOStream, preventing double-close)
            let fd = coio_stream.into_raw_fd();

            debug!("Server accepted new TLS connection (fd={})", fd);
            let processor = processor.clone();
            let name = fiber_name.to_string();
            fiber::Builder::new()
                .name(&name)
                .func_async(async move {
                    if let Err(err) = processor.process_tls_connection(fd).await {
                        error!("Failure during TLS connection processing: {err}");
                        // Ensure fd is closed on error
                        unsafe { ffi::coio_close(fd) };
                    }
                })
                .defer_non_joinable()
                .map_err(|err| {
                    // Close fd if we failed to spawn the fiber
                    unsafe { ffi::coio_close(fd) };
                    Error::ConnectionError(format!(
                        "unable to spawn fiber for TLS connection: {err}"
                    ))
                })?;
        }
    }

    /// Take ownership of the current server instance.
    ///
    /// Current server instance would be defaulted after this call.
    /// Useful to finalize chained initialization.
    pub fn take(&mut self) -> Self {
        std::mem::take(self)
    }

    fn log_ctx(&self) -> &str {
        &self.name
    }
}

/// Amount of standard HTTP methods.
/// Used for preallocating buckets for request handlers.
const STANDARD_METHODS_AMOUNT: usize = 9;

/// Router with per-method buckets.
///
/// Buckets amount is preallocated for storing them inline.
/// Constant is picked specifically to cover all standard methods.
type InnerRouter = Router<SmallMap<http::Method, SharedRequestHandler, STANDARD_METHODS_AMOUNT>>;

#[derive(Clone, Default, Builder, Debug)]
pub struct Route {
    pub path: String,
    #[builder(default)]
    pub method: http::Method,
}

impl Route {
    pub fn new(path: impl Into<String>, method: http::Method) -> Self {
        Self {
            path: path.into(),
            method,
        }
    }

    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    pub fn method(mut self, method: http::Method) -> Self {
        self.method = method;
        self
    }
}

/// Convenient methods for quick route registration.
impl Server {
    pub fn get(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::GET), handler)
    }

    pub fn post(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::POST), handler)
    }

    pub fn put(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::PUT), handler)
    }

    pub fn patch(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::PATCH), handler)
    }

    pub fn delete(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::DELETE), handler)
    }

    pub fn connect(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::CONNECT), handler)
    }

    pub fn head(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::HEAD), handler)
    }

    pub fn options(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::OPTIONS), handler)
    }

    pub fn trace(
        &mut self,
        path: impl Into<String>,
        handler: impl RequestHandler + 'static,
    ) -> Result<&mut Self, crate::server::Error> {
        self.route(Route::new(path, http::Method::TRACE), handler)
    }
}

#[derive(Clone)]
struct ServerProcessor {
    state: Rc<ServerState>,
    #[cfg(feature = "tls")]
    tls_acceptor: Option<TlsAcceptor>,
}

impl ServerProcessor {
    /// Process a plain HTTP connection.
    async fn process_http_stream(&self, stream: TcpStream) -> Result<(), Error> {
        let io = TarantoolAsyncIO::new(stream);
        self.serve_connection(io).await
    }

    /// Process a TLS connection from a raw file descriptor.
    #[cfg(feature = "tls")]
    async fn process_tls_connection(&self, fd: std::os::unix::io::RawFd) -> Result<(), Error> {
        let acceptor = self.tls_acceptor.as_ref().ok_or_else(|| {
            Error::TlsError("TLS acceptor not configured".to_string())
        })?;

        // Perform TLS handshake
        let tls_stream = acceptor.accept(fd).map_err(|e| {
            Error::TlsError(format!("TLS handshake failed: {e}"))
        })?;

        let io = TarantoolTlsIO::new(tls_stream);
        self.serve_connection(io).await
    }

    async fn serve_connection<IO>(&self, io: IO) -> Result<(), Error>
    where
        IO: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    {
        let processor = self.clone();

        let service = service_fn(move |request| {
            trace!(ctx = processor.log_ctx(); "accepted request: {request:?}");
            let processor = processor.clone();
            async move {
                processor
                    .process_request(request)
                    .await
                    .or_else(|err| processor.handle_error(err))
            }
        });

        hyper_util::server::conn::auto::Builder::new(TarantoolHyperExecutor::new(
            &self.state.server_name,
        ))
        .serve_connection(io, service)
        .await
        .map_err(|err| {
            Error::ServeExited(format!(
                "serve process resulted in error: {}",
                error_with_causes(err)
            ))
        })?;
        debug!(ctx = self.log_ctx(); "connection is finished");
        Ok(())
    }

    async fn process_request(&self, request: HyperRequest<Incoming>) -> Result<Response, Error> {
        let bucket = self
            .state
            .router
            .at(request.uri().path())
            .map_err(|_| Error::NotFound)?;

        let handler = bucket
            .value
            .get(request.method())
            .ok_or(Error::MethodNotAllowed)?;

        let params: HashMap<String, String> = bucket
            .params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        Ok((handler.0)
            .handle_async(Request {
                content: request,
                params,
            })
            .await)
    }

    fn handle_error(&self, error: Error) -> Result<Response, Error> {
        match error {
            err @ Error::NotFound => {
                let mut response = Response::new(err.to_string().into());
                *response.status_mut() = StatusCode::NOT_FOUND;
                Ok(response)
            }
            err @ Error::MethodNotAllowed => {
                let mut response = Response::new(err.to_string().into());
                *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                Ok(response)
            }
            e => Err(e),
        }
    }

    fn log_ctx(&self) -> &str {
        &self.state.server_name
    }
}

struct ServerState {
    router: InnerRouter,
    server_name: String,
}

pub struct Request {
    pub content: HyperRequest<Incoming>,
    pub params: HashMap<String, String>,
}

impl Deref for Request {
    type Target = HyperRequest<Incoming>;

    fn deref(&self) -> &Self::Target {
        &self.content
    }
}

impl DerefMut for Request {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.content
    }
}

pub type Response = HyperResponse<Body>;

#[async_trait::async_trait(?Send)]
pub trait RequestHandler {
    async fn handle_async(&self, request: Request) -> Response;
}

#[async_trait::async_trait(?Send)]
impl<F: Future<Output = Response> + 'static, FN: Fn(Request) -> F> RequestHandler for FN {
    async fn handle_async(&self, request: Request) -> Response {
        (self)(request).await
    }
}

#[derive(Clone)]
pub struct SharedRequestHandler(Rc<dyn RequestHandler>);

impl SharedRequestHandler {
    pub fn new(handler: impl RequestHandler + 'static) -> Self {
        Self(Rc::new(handler))
    }

    pub fn as_handler(&self) -> &dyn RequestHandler {
        &*self.0
    }
}

impl<T: RequestHandler + 'static> From<T> for SharedRequestHandler {
    fn from(handler: T) -> Self {
        Self::new(handler)
    }
}

#[derive(Debug, Clone)]
pub struct Body {
    data: Option<Bytes>,
}

impl Body {
    pub fn empty() -> Self {
        Self {
            data: Some(vec![].into()),
        }
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<String> for Body {
    fn from(a: String) -> Self {
        Body {
            data: Some(a.into()),
        }
    }
}

impl From<Bytes> for Body {
    fn from(a: Bytes) -> Self {
        Body { data: Some(a) }
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.get_mut().data.take().map(|d| Ok(Frame::data(d))))
    }
}

#[derive(thiserror::Error, Debug, Clone)]
pub enum Error {
    #[error("failed to init server: {}", .0)]
    InitFailed(String),
    #[error("server unexpectedly exited from serving: {}", .0)]
    ServeExited(String),
    #[error("unexpected error occurred with connection: {}", .0)]
    ConnectionError(String),
    #[error("TLS error: {}", .0)]
    TlsError(String),
    #[error("404 Not Found")]
    NotFound,
    #[error("405 Method Not Allowed")]
    MethodNotAllowed,
    #[error("invalid path, unable to register: {path}: {error}")]
    InvalidPath {
        path: String,
        #[source]
        error: matchit::InsertError,
    },
    #[error("route {path} is already occupied for method {method}")]
    RouteOccupied { path: String, method: http::Method },
}

/// Format error as a string with sources traversal.
/// Mainly used for extreme cases - when failure is unexpected.
fn error_with_causes(error: Box<dyn std::error::Error>) -> String {
    let mut error: &dyn std::error::Error = &*error;
    let mut result = error.to_string();
    while let Some(source) = error.source() {
        result.push_str(" -> ");
        result.push_str(&source.to_string());
        error = source;
    }
    result
}
