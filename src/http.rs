use futures_util::StreamExt as _;
use reqwest::header::RETRY_AFTER;
use url::Url;

use crate::error::{Error, Result};

pub(crate) async fn get_limited(
    client: &reqwest::Client,
    url: Url,
    maximum_bytes: usize,
) -> Result<Vec<u8>> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|error| Error::Http(format!("GET {url}: {error}")))?;
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            url: url.to_string(),
            status: response.status().as_u16(),
            retry_after: response
                .headers()
                .get(RETRY_AFTER)
                .and_then(parse_retry_after),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > maximum_bytes as u64)
    {
        return Err(Error::Http(format!(
            "GET {url}: Content-Length exceeds {maximum_bytes} bytes"
        )));
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or(0)
            .min(maximum_bytes as u64) as usize,
    );
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| Error::Http(format!("read {url}: {error}")))?;
        let new_length = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| Error::Http(format!("GET {url}: response length overflow")))?;
        if new_length > maximum_bytes {
            return Err(Error::Http(format!(
                "GET {url}: decoded response exceeds {maximum_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_retry_after(value: &reqwest::header::HeaderValue) -> Option<std::time::Duration> {
    let value = value.to_str().ok()?;
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(std::time::Duration::from_secs(seconds));
    }
    httpdate::parse_http_date(value)
        .ok()?
        .duration_since(std::time::SystemTime::now())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_retry_after_seconds() {
        let value = reqwest::header::HeaderValue::from_static("17");
        assert_eq!(
            parse_retry_after(&value),
            Some(std::time::Duration::from_secs(17))
        );
    }

    #[test]
    fn rejects_invalid_retry_after() {
        let value = reqwest::header::HeaderValue::from_static("eventually");
        assert_eq!(parse_retry_after(&value), None);
    }
}
