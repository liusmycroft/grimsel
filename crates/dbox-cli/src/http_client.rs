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
