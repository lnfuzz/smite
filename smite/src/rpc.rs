//! Clients for target node RPC (JSON-RPC over Unix socket, JSON over HTTP).
//!
//! A call that fails to complete is returned as an [`RpcError`]. Any other
//! failure means the call itself is wrong and panics.

use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Read/write timeout for RPCs made while executing a fuzz input. Short, so a
/// hung target is detected quickly.
///
/// To determine the timeout value, we measured target response times to invoice
/// creation within the Nyx VM while running fuzzing campaigns that saturated
/// all CPU cores. The *median* and *maximum* response times observed were:
/// - LDK: 1ms median; 11ms maximum
/// - LND: 7ms median; 91ms maximum
/// - CLN: 6ms median; 52ms maximum
/// - Eclair: 412ms median; 852ms maximum
///
/// Thus a timeout of 1s stays above the slowest observed response time, and
/// typical response times are well below it.
///
/// TODO: Once HTLC/commitment operations are supported, measure response times
/// with programs that exercise invoice resolution and increase timeout if
/// needed.
pub const FUZZ_RPC_TIMEOUT: Duration = Duration::from_secs(1);

/// Read/write timeout for RPCs made while starting a target. Long enough for a
/// heavily loaded target to answer, but bounded so a hung target cannot block
/// forever.
pub const SETUP_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Read/write timeout for RPCs made while stopping a target, for the same
/// reasons as [`SETUP_RPC_TIMEOUT`].
pub const TEARDOWN_RPC_TIMEOUT: Duration = SETUP_RPC_TIMEOUT;

/// A target RPC call failed: the connection failed, or the response timed out
/// or was cut short.
///
/// This may be a symptom of the target having crashed/hanged, or an RPC
/// failure of its own. Callers tell the two apart by checking the target's
/// liveness.
#[derive(Debug, thiserror::Error)]
#[error("{request} failed: {source}")]
pub struct RpcError {
    /// The RPC method or HTTP path of the failed call.
    request: String,
    /// The I/O error that stopped the call.
    #[source]
    source: io::Error,
}

impl RpcError {
    /// Creates an error for the call to `request` that failed with `source`.
    #[must_use]
    pub fn new(request: &str, source: io::Error) -> Self {
        Self {
            request: request.to_owned(),
            source,
        }
    }

    /// Returns the kind of the I/O error that stopped the call.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.source.kind()
    }
}

/// Passes through I/O errors that mean the call failed to complete.
///
/// # Panics
///
/// Panics on any other error, i.e., a malformed request or response.
fn call_failed(e: io::Error, request: &str) -> RpcError {
    match e.kind() {
        ErrorKind::NotFound
        | ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::WouldBlock
        | ErrorKind::TimedOut
        | ErrorKind::UnexpectedEof => RpcError::new(request, e),
        _ => panic!("malformed {request} request or response: {e}"),
    }
}

/// Sends a JSON-RPC request over the Unix socket at `socket` and returns the
/// response's `result`, with `timeout` bounding each read and write.
///
/// # Errors
///
/// Returns an [`RpcError`] if the call fails to complete: the socket does not
/// exist, the connection fails, or the response times out or is cut short.
///
/// # Panics
///
/// - If `params` cannot be serialized or the response is not valid JSON-RPC.
/// - If the target answers with a JSON-RPC `error`.
pub fn unix_rpc(
    socket: &Path,
    method: &str,
    params: impl Serialize,
    timeout: Duration,
) -> Result<Value, RpcError> {
    /// A JSON-RPC response from target. `jsonrpc` and `id` are echoed
    /// back but unused, and exactly one of `result` or `error` is set.
    #[derive(Deserialize)]
    struct RpcResponse {
        #[serde(default)]
        result: Value,
        error: Option<Value>,
    }

    let response = (|| -> io::Result<RpcResponse> {
        // Connect to target's RPC socket.
        let mut sock = UnixStream::connect(socket)?;
        sock.set_read_timeout(Some(timeout)).expect("valid timeout");
        sock.set_write_timeout(Some(timeout))
            .expect("valid timeout");

        // Write the request to the socket.
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "smite",
            "method": method,
            "params": params,
        });
        sock.write_all(&serde_json::to_vec(&request)?)?;

        // Read the response.
        serde_json::Deserializer::from_reader(BufReader::new(&mut sock))
            .into_iter()
            .next()
            .transpose()?
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("target closed the socket without answering {method}"),
                )
            })
    })()
    .map_err(|e| call_failed(e, method))?;

    if let Some(error) = response.error {
        panic!("target rejected {method}: {error}");
    }

    Ok(response.result)
}

/// Sends an HTTP `method` request (e.g., `GET` or `POST`) with `body` to
/// `localhost:{port}{path}` and returns the JSON response body, with `timeout`
/// bounding the connect and each read and write.
///
/// # Errors
///
/// Returns an [`RpcError`] if the call fails to complete: the connection fails,
/// or the response times out or is cut short.
///
/// # Panics
///
/// - If the response is neither chunked nor has a valid `Content-Length`, or its
///   body is not valid JSON.
/// - If the response status code is missing or not 2xx.
pub fn http_request(
    method: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
    timeout: Duration,
) -> Result<Value, RpcError> {
    let (status, response) = (|| -> io::Result<(String, Vec<u8>)> {
        // Connect to target's HTTP port.
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let sock = TcpStream::connect_timeout(&addr, timeout)?;
        sock.set_read_timeout(Some(timeout)).expect("valid timeout");
        sock.set_write_timeout(Some(timeout))
            .expect("valid timeout");
        let mut conn = BufReader::new(sock);

        // Write the request to the socket.
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n").into_bytes();
        for (name, value) in headers {
            write!(request, "{name}: {value}\r\n")?;
        }
        write!(request, "Content-Length: {}\r\n\r\n{body}", body.len())?;
        conn.get_mut().write_all(&request)?;

        // Read the response length.
        let mut lines = conn.by_ref().lines();
        let status = lines.next().ok_or(ErrorKind::UnexpectedEof)??;
        let mut content_length = None;
        let mut chunked = false;
        loop {
            let line = lines.next().ok_or(ErrorKind::UnexpectedEof)??;
            if line.is_empty() {
                break;
            }

            if let Some(value) = line.strip_prefix("Content-Length:") {
                content_length =
                    Some(value.trim().parse().map_err(|_| {
                        io::Error::other(format!("invalid Content-Length:{value}"))
                    })?);
            } else if line == "Transfer-Encoding: chunked" {
                chunked = true;
            }
        }

        // Read the response.
        if chunked {
            return Ok((status, read_chunked(&mut conn)?));
        }
        let len = content_length.ok_or_else(|| io::Error::other("no Content-Length"))?;
        let mut response = vec![0; len];
        conn.read_exact(&mut response)?;

        Ok((status, response))
    })()
    .map_err(|e| call_failed(e, path))?;

    // Check status after reading the body to surface rejections as panics.
    assert!(
        status
            .split_whitespace()
            .nth(1)
            .is_some_and(|code| code.starts_with('2')),
        "target rejected {path}: {}",
        String::from_utf8_lossy(&response)
    );

    Ok(serde_json::from_slice(&response).expect("valid JSON response"))
}

/// Reads a chunked HTTP body up to its last chunk.
fn read_chunked(conn: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = conn
            .by_ref()
            .lines()
            .next()
            .ok_or(ErrorKind::UnexpectedEof)??;
        let size = u64::from_str_radix(&line, 16)
            .map_err(|_| io::Error::other(format!("invalid chunk size: {line}")))?;
        if size == 0 {
            return Ok(body);
        }
        conn.by_ref().take(size).read_to_end(&mut body)?;
        // Skip the line break that ends the chunk.
        conn.read_exact(&mut [0; 2])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{Shutdown, TcpListener};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::thread::{self, JoinHandle};

    use serde_json::json;
    use tempfile::TempDir;

    /// Read/write timeout for tests where the target hangs, so the expected
    /// timeout fires quickly.
    const HANG_RPC_TIMEOUT: Duration = Duration::from_millis(50);

    /// Spawns an RPC server for one connection: it reads the request, runs
    /// `reply` on the stream, then keeps the connection open until the client
    /// closes it. The thread returns the request it read, if any.
    fn serve_unix(
        reply: impl FnOnce(&mut UnixStream) + Send + 'static,
    ) -> (TempDir, PathBuf, JoinHandle<Option<Value>>) {
        let temp_dir = TempDir::new().unwrap();
        let socket = temp_dir.path().join("rpc.sock");
        let listener = UnixListener::bind(&socket).unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = serde_json::Deserializer::from_reader(BufReader::new(&mut stream))
                .into_iter::<Value>()
                .next()
                .and_then(Result::ok);
            reply(&mut stream);
            let _ = stream.read_to_end(&mut Vec::new());
            request
        });

        (temp_dir, socket, handle)
    }

    #[test]
    fn unix_rpc_target_answers() {
        // A target may follow the response with whitespace (e.g., CLN ends
        // every response with "\n\n").
        let (_temp_dir, socket, handle) = serve_unix(|stream| {
            stream
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"smite\",\"result\":101}\n\n")
                .unwrap();
        });

        let result = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT).unwrap();
        assert_eq!(result, json!(101));

        let request = handle.join().unwrap();
        assert_eq!(
            request,
            Some(json!({
                "jsonrpc": "2.0",
                "id": "smite",
                "method": "getblockcount",
                "params": [],
            }))
        );
    }

    #[test]
    fn unix_rpc_target_down() {
        // A socket file with no listener behind it, as left by a crashed target.
        let temp_dir = TempDir::new().unwrap();
        let socket = temp_dir.path().join("rpc.sock");
        drop(UnixListener::bind(&socket).unwrap());

        let err = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    }

    #[test]
    fn unix_rpc_target_not_started() {
        // No socket file yet, as before the target has created it.
        let temp_dir = TempDir::new().unwrap();
        let socket = temp_dir.path().join("rpc.sock");

        let err = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn unix_rpc_target_hangs_during_request() {
        // A hung target stops reading, so a request larger than the socket
        // buffer cannot be written in full. The thread returns the stream
        // rather than dropping it, keeping the connection open.
        let temp_dir = TempDir::new().unwrap();
        let socket = temp_dir.path().join("rpc.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let _handle = thread::spawn(move || listener.accept().unwrap().0);

        let err = unix_rpc(
            &socket,
            "sendrawtransaction",
            json!({ "hexstring": "00".repeat(2 << 20) }),
            HANG_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn unix_rpc_target_dies_during_request() {
        // The target crashes while a request larger than the socket buffer is
        // still being written, so the rest of the write fails.
        let temp_dir = TempDir::new().unwrap();
        let socket = temp_dir.path().join("rpc.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0]).unwrap();
        });

        let err = unix_rpc(
            &socket,
            "sendrawtransaction",
            json!({ "hexstring": "00".repeat(2 << 20) }),
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    }

    #[test]
    fn unix_rpc_target_dies_before_reading_request() {
        // The target crashes before reading the request, closing with it
        // unread, which resets the connection.
        let temp_dir = TempDir::new().unwrap();
        let socket = temp_dir.path().join("rpc.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0]).unwrap();
        });

        let err = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }

    #[test]
    fn unix_rpc_target_dies_after_reading_request() {
        // The target crashes after reading the whole request, before
        // answering.
        let (_temp_dir, socket, _handle) =
            serve_unix(|stream| stream.shutdown(Shutdown::Both).unwrap());

        let err = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn unix_rpc_target_hangs_before_answering() {
        // A hung target reads the request but never answers.
        let (_temp_dir, socket, _handle) = serve_unix(|_| {});

        let err = unix_rpc(&socket, "getblockcount", json!([]), HANG_RPC_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn unix_rpc_target_dies_during_answer() {
        // The target crashes partway through writing its response.
        let (_temp_dir, socket, _handle) = serve_unix(|stream| {
            stream.write_all(br#"{"jsonrpc":"2.0","id":"#).unwrap();
            stream.shutdown(Shutdown::Both).unwrap();
        });

        let err = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    #[should_panic(expected = "malformed getblockcount request or response: expected ident")]
    fn unix_rpc_target_answers_invalid_json_panics() {
        // A target bug: the response is not JSON.
        let (_temp_dir, socket, _handle) =
            serve_unix(|stream| stream.write_all(b"not json").unwrap());

        let _ = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT);
    }

    #[test]
    #[should_panic(
        expected = "malformed getblockcount request or response: invalid length 1, expected struct RpcResponse with 2 elements"
    )]
    fn unix_rpc_target_answers_non_object_panics() {
        // A target bug: the response is JSON but not a JSON-RPC object.
        let (_temp_dir, socket, _handle) = serve_unix(|stream| stream.write_all(b"[]").unwrap());

        let _ = unix_rpc(&socket, "getblockcount", json!([]), FUZZ_RPC_TIMEOUT);
    }

    #[test]
    #[should_panic(
        expected = r#"target rejected getblockhash: {"code":-8,"message":"Block height out of range"}"#
    )]
    fn unix_rpc_target_rejects_request_panics() {
        // The target rejects a bad call, e.g., invalid params.
        let (_temp_dir, socket, _handle) = serve_unix(|stream| {
            stream
                .write_all(
                    br#"{"jsonrpc":"2.0","id":"smite","error":{"code":-8,"message":"Block height out of range"}}"#,
                )
                .unwrap();
        });

        let _ = unix_rpc(
            &socket,
            "getblockhash",
            json!({ "height": 102 }),
            FUZZ_RPC_TIMEOUT,
        );
    }

    /// Spawns an HTTP server for one connection: it reads the request (head and
    /// `Content-Length` body), runs `reply` on the stream, then keeps the
    /// connection open until the client closes it. The thread returns the request
    /// it read, if any.
    fn serve_http(
        reply: impl FnOnce(&mut TcpStream) + Send + 'static,
    ) -> (u16, JoinHandle<Option<String>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = (|| -> Option<String> {
                let mut reader = BufReader::new(&mut stream);
                let mut request = String::new();
                let mut content_length = 0;
                loop {
                    let start = request.len();
                    if reader.read_line(&mut request).ok()? == 0 {
                        return None;
                    }
                    let line = &request[start..];
                    // A blank line ends the head, and the body has no line ending.
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Content-Length:") {
                        content_length = value.trim().parse().ok()?;
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).ok()?;
                request.push_str(&String::from_utf8(body).ok()?);
                Some(request)
            })();
            reply(&mut stream);
            let _ = stream.read_to_end(&mut Vec::new());
            request
        });

        (port, handle)
    }

    #[test]
    fn http_request_get_target_answers() {
        // A GET has an empty body, so its Content-Length is 0.
        let (port, handle) = serve_http(|stream| {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"block_height\":101}")
                .unwrap();
        });

        let result = http_request(
            "GET",
            port,
            "/v1/getinfo",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap();
        assert_eq!(result, json!({"block_height": 101}));

        let request = handle.join().unwrap();
        assert_eq!(
            request.as_deref(),
            Some(
                "GET /v1/getinfo HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Grpc-Metadata-macaroon: 0201\r\n\
                 Content-Length: 0\r\n\
                 \r\n"
            )
        );
    }

    #[test]
    fn http_request_post_target_answers() {
        // Every caller header is sent. The target keeps the connection alive,
        // so the body ends at Content-Length, which follows other headers.
        let (port, handle) = serve_http(|stream| {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Thu, 26 Nov 2026 00:00:00 GMT\r\nContent-Length: 3\r\n\r\n101",
                )
                .unwrap();
        });

        let result = http_request(
            "POST",
            port,
            "/getblockcount",
            &[
                ("Authorization", "Basic OmZ1enpwYXNz"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "[]",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap();
        assert_eq!(result, json!(101));

        let request = handle.join().unwrap();
        assert_eq!(
            request.as_deref(),
            Some(
                "POST /getblockcount HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Authorization: Basic OmZ1enpwYXNz\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: 2\r\n\
                 \r\n\
                 []"
            )
        );
    }

    #[test]
    fn http_request_target_down() {
        // A port with no listener behind it, as left by a crashed target.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let err = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    }

    #[test]
    fn http_request_target_hangs_during_request() {
        // A hung target stops reading, so a request larger than the socket
        // buffers cannot be written in full. The thread returns the stream
        // rather than dropping it, keeping the connection open.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let _handle = thread::spawn(move || listener.accept().unwrap().0);

        let err = http_request(
            "POST",
            port,
            "/sendrawtransaction",
            &[("Grpc-Metadata-macaroon", "0201")],
            &format!(r#"{{"hexstring":"{}"}}"#, "00".repeat(32 << 20)),
            HANG_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn http_request_target_dies_during_request() {
        // The target crashes while a request larger than the socket buffers is
        // still being written, so the rest of the write fails.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0]).unwrap();
        });

        let err = http_request(
            "POST",
            port,
            "/sendrawtransaction",
            &[("Grpc-Metadata-macaroon", "0201")],
            &format!(r#"{{"hexstring":"{}"}}"#, "00".repeat(32 << 20)),
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }

    #[test]
    fn http_request_target_dies_before_reading_request() {
        // The target crashes before reading the request, closing with it
        // unread, which resets the connection.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0]).unwrap();
        });

        let err = http_request(
            "POST",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "[]",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }

    #[test]
    fn http_request_target_dies_after_reading_request() {
        // The target crashes after reading the whole request, before
        // answering.
        let (port, _handle) = serve_http(|stream| stream.shutdown(Shutdown::Both).unwrap());

        let err = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn http_request_target_hangs_before_answering() {
        // A hung target reads the request but never answers.
        let (port, _handle) = serve_http(|_| {});

        let err = http_request(
            "POST",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "[]",
            HANG_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn http_request_target_dies_during_answer_head() {
        // The target crashes partway through writing the response head.
        let (port, _handle) = serve_http(|stream| {
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-").unwrap();
            stream.shutdown(Shutdown::Both).unwrap();
        });

        let err = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn http_request_target_dies_during_answer_body() {
        // The target crashes partway through writing the response body.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n10")
                .unwrap();
            stream.shutdown(Shutdown::Both).unwrap();
        });

        let err = http_request(
            "POST",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "[]",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    #[should_panic(expected = "target rejected /getblockcount: 101")]
    fn http_request_target_answers_without_status_code_panics() {
        // A target bug: the status line has no status code.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(b"HTTP/1.1\r\nContent-Length: 3\r\n\r\n101")
                .unwrap();
        });

        let _ = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        );
    }

    #[test]
    fn http_request_target_answers_chunked() {
        // LND's Go net/http sends this for a body over 2048 bytes.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\nA\r\n1234567890\r\n1\r\n]\r\n0\r\n\r\n",
                )
                .unwrap();
        });

        let result = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        )
        .unwrap();
        assert_eq!(result, json!([1_234_567_890]));
    }

    #[test]
    fn http_request_target_dies_during_chunked_answer() {
        // The target crashes inside a chunk, or before the next one.
        for body in ["3\r\n10", "3\r\n101\r\n"] {
            let (port, _handle) = serve_http(move |stream| {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}"
                )
                .unwrap();
                stream.shutdown(Shutdown::Both).unwrap();
            });

            let err = http_request(
                "GET",
                port,
                "/getblockcount",
                &[("Grpc-Metadata-macaroon", "0201")],
                "",
                FUZZ_RPC_TIMEOUT,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    #[should_panic(
        expected = "malformed /getblockcount request or response: invalid chunk size: xyz"
    )]
    fn http_request_target_answers_invalid_chunk_size_panics() {
        // A target bug: the chunk size is not a hex number.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n101")
                .unwrap();
        });

        let _ = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        );
    }

    #[test]
    #[should_panic(expected = "malformed /getblockcount request or response: no Content-Length")]
    fn http_request_target_answers_without_content_length_panics() {
        // A target bug: the response does not say how long its body is.
        let (port, _handle) = serve_http(|stream| {
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n101").unwrap();
        });

        let _ = http_request(
            "POST",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "[]",
            FUZZ_RPC_TIMEOUT,
        );
    }

    #[test]
    #[should_panic(
        expected = "malformed /getblockcount request or response: invalid Content-Length: abc"
    )]
    fn http_request_target_answers_invalid_content_length_panics() {
        // A target bug: the Content-Length is not a number.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n101")
                .unwrap();
        });

        let _ = http_request(
            "GET",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "",
            FUZZ_RPC_TIMEOUT,
        );
    }

    #[test]
    #[should_panic(expected = "valid JSON response")]
    fn http_request_target_answers_invalid_json_panics() {
        // A target bug: the response body is not JSON.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nnot json")
                .unwrap();
        });

        let _ = http_request(
            "POST",
            port,
            "/getblockcount",
            &[("Grpc-Metadata-macaroon", "0201")],
            "[]",
            FUZZ_RPC_TIMEOUT,
        );
    }

    #[test]
    #[should_panic(
        expected = r#"target rejected /getblockhash: {"code":-8,"message":"Block height out of range"}"#
    )]
    fn http_request_target_rejects_request_panics() {
        // The target rejects a bad call, e.g., invalid params.
        let (port, _handle) = serve_http(|stream| {
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 49\r\n\r\n{\"code\":-8,\"message\":\"Block height out of range\"}",
                )
                .unwrap();
        });

        let _ = http_request(
            "GET",
            port,
            "/getblockhash",
            &[("Grpc-Metadata-macaroon", "0201")],
            r#"{"height":102}"#,
            FUZZ_RPC_TIMEOUT,
        );
    }
}
