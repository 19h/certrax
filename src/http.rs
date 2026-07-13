use futures_util::StreamExt as _;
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
        .map_err(|error| Error::Http(format!("GET {url}: {error}")))?
        .error_for_status()
        .map_err(|error| Error::Http(format!("GET {url}: {error}")))?;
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
