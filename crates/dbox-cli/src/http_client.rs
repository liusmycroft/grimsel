use std::io::Read;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::error::{CliError, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

pub trait HttpClient: Send + Sync {
    fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse>;
    fn post_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse>;
    fn put_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse>;
    fn patch_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse>;
    fn delete(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse>;
    fn download_bytes(&self, url: &str) -> Result<Vec<u8>>;
    fn post_json_with_limits(
        &self,
        url: &str,
        body: &Value,
        bearer: Option<&str>,
        _timeout: Duration,
        _max_response_bytes: u64,
    ) -> Result<HttpResponse> {
        self.post_json(url, body, bearer)
    }
    fn post_json_bytes_with_limits(
        &self,
        url: &str,
        body_bytes: &[u8],
        bearer: Option<&str>,
        timeout: Duration,
        max_response_bytes: u64,
    ) -> Result<HttpResponse> {
        let parsed: Value = serde_json::from_slice(body_bytes)?;
        self.post_json_with_limits(url, &parsed, bearer, timeout, max_response_bytes)
    }
}

#[derive(Debug, Clone)]
pub struct UreqHttpClient {
    agent: ureq::Agent,
    download_agent: ureq::Agent,
}

impl UreqHttpClient {
    pub fn new() -> Self {
        install_rustls_ring_provider();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into();
        let download_agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(DOWNLOAD_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into();
        Self {
            agent,
            download_agent,
        }
    }
}

impl Default for UreqHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

fn install_rustls_ring_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

fn read_response(mut resp: ureq::http::Response<ureq::Body>) -> Result<HttpResponse> {
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|err| CliError::Http(format!("failed reading HTTP body: {err}")))?;
    Ok(HttpResponse { status, body })
}

impl HttpClient for UreqHttpClient {
    fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
        let mut req = self.agent.get(url).header("Accept", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .call()
            .map_err(|err| CliError::Http(format!("GET {url} failed: {err}")))?;
        read_response(resp)
    }

    fn post_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
        let mut req = self
            .agent
            .post(url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .send_json(body)
            .map_err(|err| CliError::Http(format!("POST {url} failed: {err}")))?;
        read_response(resp)
    }

    fn post_json_with_limits(
        &self,
        url: &str,
        body: &Value,
        bearer: Option<&str>,
        timeout: Duration,
        max_response_bytes: u64,
    ) -> Result<HttpResponse> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build()
            .into();
        let mut req = agent
            .post(url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let mut resp = req
            .send_json(body)
            .map_err(|err| CliError::Http(format!("POST {url} failed: {err}")))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(max_response_bytes)
            .read_to_string()
            .map_err(|err| CliError::Http(format!("failed reading HTTP body: {err}")))?;
        Ok(HttpResponse { status, body })
    }

    fn post_json_bytes_with_limits(
        &self,
        url: &str,
        body_bytes: &[u8],
        bearer: Option<&str>,
        timeout: Duration,
        max_response_bytes: u64,
    ) -> Result<HttpResponse> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build()
            .into();
        let mut req = agent
            .post(url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let mut resp = req
            .send(body_bytes)
            .map_err(|err| CliError::Http(format!("POST {url} failed: {err}")))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(max_response_bytes)
            .read_to_string()
            .map_err(|err| CliError::Http(format!("failed reading HTTP body: {err}")))?;
        Ok(HttpResponse { status, body })
    }

    fn put_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
        let mut req = self
            .agent
            .put(url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .send_json(body)
            .map_err(|err| CliError::Http(format!("PUT {url} failed: {err}")))?;
        read_response(resp)
    }

    fn patch_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
        let mut req = self
            .agent
            .patch(url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .send_json(body)
            .map_err(|err| CliError::Http(format!("PATCH {url} failed: {err}")))?;
        read_response(resp)
    }

    fn delete(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
        let mut req = self.agent.delete(url).header("Accept", "application/json");
        if let Some(tok) = bearer {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .call()
            .map_err(|err| CliError::Http(format!("DELETE {url} failed: {err}")))?;
        read_response(resp)
    }

    fn download_bytes(&self, url: &str) -> Result<Vec<u8>> {
        let mut resp = self
            .download_agent
            .get(url)
            .call()
            .map_err(|err| CliError::Http(format!("download {url} failed: {err}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(CliError::Http(format!(
                "download {url} returned HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            )));
        }
        let mut bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .read_to_end(&mut bytes)
            .map_err(|err| CliError::Http(format!("failed reading bytes from {url}: {err}")))?;
        Ok(bytes)
    }
}

pub fn check_health_once(client: &dyn HttpClient, url: &str) -> bool {
    matches!(client.get(url, None), Ok(resp) if resp.is_success())
}

pub fn wait_for_health(
    client: &dyn HttpClient,
    label: &str,
    url: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let last_err = match client.get(url, None) {
            Ok(resp) if resp.is_success() => return Ok(()),
            Ok(resp) => format!("HTTP {}", resp.status),
            Err(err) => err.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(CliError::Http(format!(
                "timed out waiting for {label} health check at {url} (last error: {last_err})"
            )));
        }
        thread::sleep(poll_interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type RecordedPost = (String, Value, Option<String>);

    struct DefaultFallbackMock {
        seen: Arc<Mutex<Vec<RecordedPost>>>,
    }

    impl HttpClient for DefaultFallbackMock {
        fn get(&self, _url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
            unreachable!()
        }

        fn post_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.seen
                .lock()
                .unwrap()
                .push((url.to_string(), body.clone(), bearer.map(ToString::to_string)));
            Ok(HttpResponse {
                status: 200,
                body: r#"{"ok":true}"#.to_string(),
            })
        }

        fn put_json(&self, _url: &str, _body: &Value, _bearer: Option<&str>) -> Result<HttpResponse> {
            unreachable!()
        }

        fn patch_json(&self, _url: &str, _body: &Value, _bearer: Option<&str>) -> Result<HttpResponse> {
            unreachable!()
        }

        fn delete(&self, _url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
            unreachable!()
        }

        fn download_bytes(&self, _url: &str) -> Result<Vec<u8>> {
            unreachable!()
        }
    }

    fn spawn_one_shot_http_server(
        status_line: &'static str,
        response_body: Vec<u8>,
        delay: Duration,
    ) -> (String, Arc<Mutex<String>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured);
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            let mut is_chunked = false;
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&req_buf[..pos]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                && v.to_ascii_lowercase().contains("chunked")
                            {
                                is_chunked = true;
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    let body_done = if is_chunked {
                        req_buf[end..].ends_with(b"0\r\n\r\n")
                    } else {
                        req_buf.len() >= end + content_len
                    };
                    if body_done {
                        break;
                    }
                }
            }
            *captured_clone.lock().unwrap() = String::from_utf8_lossy(&req_buf).into_owned();
            if !delay.is_zero() {
                thread::sleep(delay);
            }
            let headers = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&response_body);
            let _ = stream.flush();
        });
        (format!("http://{addr}/test"), captured, handle)
    }

    #[test]
    fn default_post_json_with_limits_forwards_to_post_json() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let client = DefaultFallbackMock {
            seen: Arc::clone(&seen),
        };
        let payload = serde_json::json!({"hello": "world"});
        let resp = client
            .post_json_with_limits(
                "http://127.0.0.1:8080/v1/workspaces/ws/private/seal",
                &payload,
                Some("tok-123"),
                Duration::from_secs(60),
                96 * 1024 * 1024,
            )
            .expect("default forwarding should succeed");
        assert_eq!(resp.status, 200);
        let calls = seen.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "http://127.0.0.1:8080/v1/workspaces/ws/private/seal");
        assert_eq!(calls[0].1, payload);
        assert_eq!(calls[0].2.as_deref(), Some("tok-123"));
    }

    #[test]
    fn ureq_post_json_with_limits_reads_over_10_mib_and_forwards_bearer() {
        let padding = "x".repeat(11 * 1024 * 1024);
        let resp_body = format!(r#"{{"pad":"{padding}"}}"#).into_bytes();
        let expected_len = resp_body.len();
        let (url, captured, handle) =
            spawn_one_shot_http_server("200 OK", resp_body, Duration::ZERO);

        let client = UreqHttpClient::new();
        let req_body = serde_json::json!({"session_id": "s-1"});
        let resp = client
            .post_json_with_limits(
                &url,
                &req_body,
                Some("adm-key"),
                Duration::from_secs(60),
                96 * 1024 * 1024,
            )
            .expect("11 MiB body should succeed under 96 MiB limit");
        handle.join().expect("server thread");

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.len(), expected_len);
        let raw_req = captured.lock().unwrap();
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains("authorization: bearer adm-key"),
            "unexpected raw request headers: {raw_req}"
        );
        let (_, body_part) = raw_req
            .split_once("\r\n\r\n")
            .expect("HTTP request should contain header/body separator");
        let parsed_body: Value = serde_json::from_str(body_part).expect("valid JSON request body");
        assert_eq!(parsed_body, req_body);
    }

    #[test]
    fn ureq_post_json_with_limits_enforces_response_limit_timeout_and_preserves_http_status() {
        // 1. Body exceeding max_response_bytes fails cleanly.
        let oversized = vec![b'a'; 4096];
        let (url, _, handle) = spawn_one_shot_http_server("200 OK", oversized, Duration::ZERO);
        let client = UreqHttpClient::new();
        let err = client
            .post_json_with_limits(
                &url,
                &serde_json::json!({}),
                None,
                Duration::from_secs(5),
                1024,
            )
            .unwrap_err();
        handle.join().expect("server thread");
        assert!(matches!(err, CliError::Http(_)));

        // 2. HTTP 409 error status is returned verbatim (not converted to transport error).
        let conflict_body = br#"{"error":{"code":"PRIVATE_SESSION_ACTIVE","message":"busy"}}"#.to_vec();
        let (url, _, handle) =
            spawn_one_shot_http_server("409 Conflict", conflict_body, Duration::ZERO);
        let resp = client
            .post_json_with_limits(
                &url,
                &serde_json::json!({}),
                None,
                Duration::from_secs(5),
                64 * 1024,
            )
            .expect("409 should return HttpResponse");
        handle.join().expect("server thread");
        assert_eq!(resp.status, 409);
        assert!(resp.body.contains("PRIVATE_SESSION_ACTIVE"));

        // 3. Global timeout aborts slow server response.
        let (url, _, handle) =
            spawn_one_shot_http_server("200 OK", b"{}".to_vec(), Duration::from_millis(800));
        let timeout_err = client
            .post_json_with_limits(
                &url,
                &serde_json::json!({}),
                None,
                Duration::from_millis(120),
                64 * 1024,
            )
            .unwrap_err();
        let _ = handle.join();
        assert!(matches!(timeout_err, CliError::Http(_)));
    }

    #[test]
    fn post_json_bytes_with_limits_forwards_by_default_and_sends_raw_bytes() {
        // 1. Default trait implementation deserializes bytes and delegates to post_json.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mock = DefaultFallbackMock {
            seen: Arc::clone(&seen),
        };
        let raw_json = br#"{"session_id":"s-raw","seal_seq":3}"#;
        let resp = mock
            .post_json_bytes_with_limits(
                "http://127.0.0.1:8080/v1/workspaces/ws/private/seal",
                raw_json,
                Some("tok-raw"),
                Duration::from_secs(60),
                96 * 1024 * 1024,
            )
            .expect("default bytes forwarding should succeed");
        assert_eq!(resp.status, 200);
        let calls = seen.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            serde_json::json!({"session_id": "s-raw", "seal_seq": 3})
        );
        assert_eq!(calls[0].2.as_deref(), Some("tok-raw"));

        // 2. UreqHttpClient sends raw bytes directly with JSON content type and bearer header.
        let (url, captured, handle) =
            spawn_one_shot_http_server("200 OK", br#"{"accepted":true}"#.to_vec(), Duration::ZERO);
        let client = UreqHttpClient::new();
        let resp = client
            .post_json_bytes_with_limits(
                &url,
                raw_json,
                Some("adm-bytes"),
                Duration::from_secs(10),
                64 * 1024,
            )
            .expect("ureq raw bytes POST should succeed");
        handle.join().expect("server thread");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, r#"{"accepted":true}"#);
        let raw_req = captured.lock().unwrap();
        let lower = raw_req.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer adm-bytes"));
        assert!(lower.contains("content-type: application/json"));
        let (_, body_part) = raw_req.split_once("\r\n\r\n").expect("header separator");
        assert_eq!(body_part.as_bytes(), raw_json);
    }
}
