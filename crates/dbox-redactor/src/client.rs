//! Public HTTP and SSE client for `dbox-server` file completion and declassification endpoints.

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL};

use crate::error::RedactorError;
use crate::types::{
    CompletionStreamEvent, CompletionsResponse, DeclassifyOutcome, DeclassifyRequest,
    FileCompletionRecord, LaggedEvent, ReviewStatus, StatusUpdateOutcome,
    UpdateCompletionStatusRequest,
};

const REST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REST_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
const MAX_SSE_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Authenticated HTTP/SSE client for `dbox-server` public completion and declassification endpoints.
#[derive(Clone)]
pub struct RedactorClient {
    base_url: String,
    agent_key: String,
    rest_client: reqwest::Client,
    stream_client: reqwest::Client,
}

impl fmt::Debug for RedactorClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactorClient")
            .field("base_url", &self.base_url)
            .field("agent_key", &"[REDACTED]")
            .finish()
    }
}

impl RedactorClient {
    /// Creates a new [`RedactorClient`] targeting `base_url` with the given bearer `agent_key`.
    pub fn new(
        base_url: impl Into<String>,
        agent_key: impl Into<String>,
    ) -> Result<Self, RedactorError> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(RedactorError::Config(
                "client base_url must not be empty".to_string(),
            ));
        }
        let agent_key = agent_key.into().trim().to_string();
        if agent_key.is_empty() {
            return Err(RedactorError::Config(
                "client agent_key must not be empty".to_string(),
            ));
        }

        let rest_client = reqwest::Client::builder()
            .connect_timeout(REST_CONNECT_TIMEOUT)
            .timeout(REST_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| {
                RedactorError::HttpTransport(format!("failed to build HTTP client: {err}"))
            })?;

        let stream_client = reqwest::Client::builder()
            .connect_timeout(STREAM_CONNECT_TIMEOUT)
            .build()
            .map_err(|err| {
                RedactorError::HttpTransport(format!("failed to build SSE HTTP client: {err}"))
            })?;

        Ok(Self {
            base_url,
            agent_key,
            rest_client,
            stream_client,
        })
    }

    /// Queries `GET /v1/operations/completions` for durable backfill or status inspection.
    pub async fn list_completions(
        &self,
        workspace_id: &str,
        since_id: u64,
        status: Option<ReviewStatus>,
        limit: usize,
    ) -> Result<CompletionsResponse, RedactorError> {
        let url = format!("{}/v1/operations/completions", self.base_url);
        let since_str = since_id.to_string();
        let limit_str = limit.to_string();
        let mut query: Vec<(&str, String)> = vec![
            ("workspace_id", workspace_id.to_string()),
            ("since_id", since_str),
            ("limit", limit_str),
        ];
        if let Some(st) = status {
            query.push(("status", st.as_str().to_string()));
        }

        let resp = self
            .rest_client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.agent_key))
            .header(ACCEPT, "application/json")
            .query(&query)
            .send()
            .await
            .map_err(|err| {
                RedactorError::HttpTransport(format!(
                    "GET /v1/operations/completions failed: {err}"
                ))
            })?;

        let status_code = resp.status();
        if !status_code.is_success() {
            let message = read_bounded_error_body(resp).await;
            return Err(RedactorError::HttpStatus {
                status: status_code.as_u16(),
                message,
            });
        }

        resp.json::<CompletionsResponse>().await.map_err(|err| {
            RedactorError::InvalidResponse(format!(
                "failed to decode completions response JSON: {err}"
            ))
        })
    }

    /// Connects to `GET /v1/operations/completions/stream` and returns a framed SSE event stream.
    pub async fn stream_completions(
        &self,
        workspace_id: &str,
        since_id: u64,
    ) -> Result<CompletionSseStream, RedactorError> {
        let url = format!("{}/v1/operations/completions/stream", self.base_url);
        let since_str = since_id.to_string();

        let resp = self
            .stream_client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.agent_key))
            .header(ACCEPT, "text/event-stream")
            .header(CACHE_CONTROL, "no-cache")
            .query(&[
                ("workspace_id", workspace_id),
                ("since_id", since_str.as_str()),
            ])
            .send()
            .await
            .map_err(|err| {
                RedactorError::HttpTransport(format!(
                    "GET /v1/operations/completions/stream failed: {err}"
                ))
            })?;

        let status_code = resp.status();
        if !status_code.is_success() {
            let message = read_bounded_error_body(resp).await;
            return Err(RedactorError::HttpStatus {
                status: status_code.as_u16(),
                message,
            });
        }

        let byte_stream = resp.bytes_stream().map(|res| {
            res.map(|chunk| chunk.to_vec()).map_err(|err| {
                RedactorError::HttpTransport(format!("SSE stream read error: {err}"))
            })
        });

        Ok(CompletionSseStream::new(Box::pin(byte_stream)))
    }

    /// Reports a review status transition via `PATCH /v1/operations/completions/{completion_id}/status`.
    pub async fn update_completion_status(
        &self,
        completion_id: u64,
        req: &UpdateCompletionStatusRequest,
    ) -> Result<StatusUpdateOutcome, RedactorError> {
        let url = format!(
            "{}/v1/operations/completions/{completion_id}/status",
            self.base_url
        );
        let resp = self
            .rest_client
            .patch(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.agent_key))
            .header(ACCEPT, "application/json")
            .json(req)
            .send()
            .await
            .map_err(|err| {
                RedactorError::HttpTransport(format!(
                    "PATCH /v1/operations/completions/{completion_id}/status failed: {err}"
                ))
            })?;

        let status_code = resp.status();
        if status_code == StatusCode::CONFLICT {
            return Ok(StatusUpdateOutcome::Superseded);
        }
        if status_code == StatusCode::NOT_FOUND {
            return Ok(StatusUpdateOutcome::NotFound);
        }
        if status_code == StatusCode::FORBIDDEN {
            let message = read_bounded_error_body(resp).await;
            return Ok(StatusUpdateOutcome::Forbidden(message));
        }
        if !status_code.is_success() {
            let message = read_bounded_error_body(resp).await;
            return Err(RedactorError::HttpStatus {
                status: status_code.as_u16(),
                message,
            });
        }
        Ok(StatusUpdateOutcome::Updated)
    }

    /// Submits a version- and digest-bound declassification request via `POST /v1/taint/declassify`.
    pub async fn declassify(
        &self,
        req: &DeclassifyRequest,
    ) -> Result<DeclassifyOutcome, RedactorError> {
        let url = format!("{}/v1/taint/declassify", self.base_url);
        let resp = self
            .rest_client
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.agent_key))
            .header(ACCEPT, "application/json")
            .json(req)
            .send()
            .await
            .map_err(|err| {
                RedactorError::HttpTransport(format!("POST /v1/taint/declassify failed: {err}"))
            })?;

        let status_code = resp.status();
        if status_code == StatusCode::CONFLICT {
            return Ok(DeclassifyOutcome::Superseded);
        }
        if !status_code.is_success() {
            let message = read_bounded_error_body(resp).await;
            return Err(RedactorError::HttpStatus {
                status: status_code.as_u16(),
                message,
            });
        }
        Ok(DeclassifyOutcome::Approved)
    }
}

type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Vec<u8>, RedactorError>> + Send>>;

/// Streaming SSE parser yielding [`CompletionStreamEvent`] frames from `/v1/operations/completions/stream`.
pub struct CompletionSseStream {
    stream: BoxByteStream,
    raw_buf: Vec<u8>,
    parser: SseParser,
    pending_events: VecDeque<CompletionStreamEvent>,
}

impl CompletionSseStream {
    fn new(stream: BoxByteStream) -> Self {
        Self {
            stream,
            raw_buf: Vec::new(),
            parser: SseParser::default(),
            pending_events: VecDeque::new(),
        }
    }

    /// Reads the next complete SSE event, returning `Ok(None)` cleanly on EOF/disconnect.
    pub async fn next_event(&mut self) -> Result<Option<CompletionStreamEvent>, RedactorError> {
        loop {
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(Some(event));
            }
            match self.stream.next().await {
                None => return Ok(None),
                Some(Err(err)) => return Err(err),
                Some(Ok(chunk)) => {
                    if self.raw_buf.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
                        return Err(RedactorError::InvalidResponse(
                            "SSE event buffer exceeded maximum allowed size".to_string(),
                        ));
                    }
                    self.raw_buf.extend_from_slice(&chunk);
                    self.drain_lines()?;
                }
            }
        }
    }

    fn drain_lines(&mut self) -> Result<(), RedactorError> {
        let mut consumed = 0usize;
        while let Some(rel_pos) = self.raw_buf[consumed..].iter().position(|&b| b == b'\n') {
            let line_end = consumed + rel_pos;
            let mut line_bytes = &self.raw_buf[consumed..line_end];
            if line_bytes.last() == Some(&b'\r') {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            let line = std::str::from_utf8(line_bytes).map_err(|_| {
                RedactorError::InvalidResponse("SSE stream contained invalid UTF-8".to_string())
            })?;
            if let Some(event) = self.parser.feed_line(line)? {
                self.pending_events.push_back(event);
            }
            consumed = line_end + 1;
        }
        if consumed > 0 {
            self.raw_buf.drain(..consumed);
        }
        Ok(())
    }
}

#[derive(Default)]
struct SseParser {
    event_type: Option<String>,
    event_id: Option<String>,
    data_lines: Vec<String>,
}

impl SseParser {
    fn feed_line(&mut self, line: &str) -> Result<Option<CompletionStreamEvent>, RedactorError> {
        if line.is_empty() {
            return self.dispatch();
        }
        if line.starts_with(':') {
            // Comment / keepalive line.
            return Ok(None);
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event_type = Some(raw_value.to_string());
            }
            "data" => {
                self.data_lines.push(raw_value.to_string());
            }
            "id" if !raw_value.contains('\0') => {
                self.event_id = Some(raw_value.to_string());
            }
            _ => {}
        }
        Ok(None)
    }

    fn dispatch(&mut self) -> Result<Option<CompletionStreamEvent>, RedactorError> {
        let event_type = self.event_type.take().unwrap_or_default();
        let event_id = self.event_id.take();
        if self.data_lines.is_empty() {
            return Ok(None);
        }
        let payload = self.data_lines.join("\n");
        self.data_lines.clear();

        match event_type.as_str() {
            "completion" => {
                let record: FileCompletionRecord =
                    serde_json::from_str(&payload).map_err(|err| {
                        RedactorError::InvalidResponse(format!(
                            "invalid SSE completion JSON payload: {err}"
                        ))
                    })?;
                let parsed_id = event_id
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                Ok(Some(CompletionStreamEvent::Completion {
                    id: parsed_id,
                    record: Box::new(record),
                }))
            }
            "lagged" => {
                let lagged: LaggedEvent = serde_json::from_str(&payload).map_err(|err| {
                    RedactorError::InvalidResponse(format!(
                        "invalid SSE lagged JSON payload: {err}"
                    ))
                })?;
                Ok(Some(CompletionStreamEvent::Lagged(lagged)))
            }
            _ => {
                // Ignore unrecognized SSE event types (such as heartbeat/keepalive events).
                Ok(None)
            }
        }
    }
}

async fn read_bounded_error_body(resp: reqwest::Response) -> String {
    let status = resp.status();
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(Ok(chunk)) = stream.next().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(chunk.len());
        buf.extend_from_slice(&chunk[..take]);
    }
    let raw = String::from_utf8_lossy(&buf);
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("unexpected server error")
            .to_string()
    } else {
        collapsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;

    #[test]
    fn client_debug_redacts_agent_key() {
        let secret = concat!("grk_", "agt_", "0123456789abcdef0123456789abcdef");
        let client = RedactorClient::new("http://127.0.0.1:8080/", secret).unwrap();
        let dbg = format!("{client:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn sse_stream_parses_chunked_crlf_comments_completion_and_lagged() {
        let payload = concat!(
            ": keepalive comment\r\n",
            "\r\n",
            "event: heartbeat\r\n",
            "data: {}\r\n",
            "\r\n",
            "event: completion\r\n",
            "id: 7\r\n",
            "data: {\"completion_id\":7,\"request_id\":\"r7\",\"workspace_id\":\"prod\",",
            "\"producer_id\":\"a\",\"object_ref\":\"inode:1:2\",\"object_version\":2,",
            "\"path\":\"/workspace/outbox/x.md\",\"content_sha256\":\"",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "\",\"effective_conf\":[\"secret:env\"],\"effective_integ\":[],",
            "\"effective_conf_classes\":[\"secret:env\"],\"effective_integ_classes\":[],",
            "\"review_status\":\"Ready\",\"model_hash\":\"m1\",\"created_at_ns\":1,\"updated_at_ns\":1}\r\n",
            "\r\n",
            "event: lagged\n",
            "data: {\"skipped\": 5,\n",
            "data: \"latest_completion_id\": 12}\n",
            "\n"
        );
        // Split into tiny 7-byte chunks to exercise cross-chunk framing.
        let chunks: Vec<Result<Vec<u8>, RedactorError>> = payload
            .as_bytes()
            .chunks(7)
            .map(|c| Ok(c.to_vec()))
            .collect();
        let mut sse = CompletionSseStream::new(Box::pin(stream::iter(chunks)));

        let first = sse.next_event().await.unwrap().expect("completion event");
        match first {
            CompletionStreamEvent::Completion { id, record } => {
                assert_eq!(id, Some(7));
                assert_eq!(record.completion_id, 7);
                assert_eq!(record.object_version, 2);
                assert_eq!(record.review_status, ReviewStatus::Ready);
            }
            other => panic!("expected Completion, got {other:?}"),
        }

        let second = sse.next_event().await.unwrap().expect("lagged event");
        assert_eq!(
            second,
            CompletionStreamEvent::Lagged(LaggedEvent {
                skipped: 5,
                resync_required: false,
                latest_completion_id: 12,
                last_updated_seq: 0,
            })
        );

        assert!(sse.next_event().await.unwrap().is_none());
    }
}
