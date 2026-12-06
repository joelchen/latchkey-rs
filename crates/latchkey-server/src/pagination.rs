//! Cursor-based pagination helpers (`server/pagination.go`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use latchkey_datastore::Page;
use latchkey_proto::{ConnectCode, ConnectError, PaginationRequest, PaginationResponse};

pub const DEFAULT_PAGE_SIZE: usize = 50;
pub const MAX_PAGE_SIZE: usize = 200;

#[derive(Serialize, Deserialize)]
struct Cursor {
    #[serde(rename = "o")]
    offset: usize,
}

/// Decodes a `PaginationRequest` into a `latchkey_datastore::Page`.
pub fn page_of(req: Option<&PaginationRequest>) -> Result<Page, ConnectError> {
    let mut limit = DEFAULT_PAGE_SIZE;
    let mut offset = 0usize;
    if let Some(p) = req {
        if p.page_size < 0 {
            return Err(ConnectError::new(
                ConnectCode::InvalidArgument,
                format!("page_size {} is negative", p.page_size),
            ));
        }
        if p.page_size > 0 {
            limit = (p.page_size as usize).min(MAX_PAGE_SIZE);
        }
        if let Some(cur) = p.cursor.as_deref()
            && !cur.is_empty()
        {
            offset = decode_cursor(cur)?;
        }
    }
    Ok(Page { offset, limit })
}

/// Builds a `PaginationResponse` from the current `Page`, items returned, and total matching count.
pub fn page_response(p: Page, count: usize, total: usize) -> PaginationResponse {
    let next = p.offset.saturating_add(count);
    let next_cursor = if count > 0 && next < total {
        Some(encode_cursor(next))
    } else {
        None
    };
    let previous_cursor = if p.offset > 0 {
        Some(encode_cursor(p.offset.saturating_sub(p.limit)))
    } else {
        None
    };
    PaginationResponse {
        total: total.min(i32::MAX as usize) as i32,
        previous_cursor,
        next_cursor,
    }
}

/// Paginates an in-memory slice according to `PaginationRequest`.
pub fn slice_page<T: Clone>(
    items: &[T],
    req: Option<&PaginationRequest>,
) -> Result<(Vec<T>, PaginationResponse), ConnectError> {
    let p = page_of(req)?;
    let total = items.len();
    if p.offset >= total {
        return Ok((Vec::new(), page_response(p, 0, total)));
    }
    let end = (p.offset + p.limit).min(total);
    let slice = items[p.offset..end].to_vec();
    let resp = page_response(p, slice.len(), total);
    Ok((slice, resp))
}

pub fn encode_cursor(offset: usize) -> String {
    let bytes = serde_json::to_vec(&Cursor { offset }).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_cursor(s: &str) -> Result<usize, ConnectError> {
    let raw = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| ConnectError::new(ConnectCode::InvalidArgument, "invalid page cursor"))?;
    let c: Cursor = serde_json::from_slice(&raw)
        .map_err(|_| ConnectError::new(ConnectCode::InvalidArgument, "invalid page cursor"))?;
    if c.offset > i32::MAX as usize {
        return Err(ConnectError::new(
            ConnectCode::InvalidArgument,
            "invalid page cursor",
        ));
    }
    Ok(c.offset)
}
