use super::Finding;

const MAX_HEADERS: usize = 64;

/// Returns `None` unless the payload starts with an HTTP/1.x request line.
pub(super) fn classify(payload: &[u8]) -> Option<Finding> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    // A partial parse still yields the headers read so far.
    let parsed = request.parse(payload);
    if parsed.is_err() {
        return request_line(payload);
    }
    if request.method.is_none() || request.version.is_none() {
        return None;
    }
    let host = request
        .headers
        .iter()
        .take_while(|h| !h.name.is_empty())
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(|v| v.trim().split(':').next().unwrap_or_default().to_owned());
    Some(Finding::HttpRequest { host })
}

/// A valid request line followed by bytes that are not headers. Measured in
/// December 2026: such payloads pass as HTTP, while the same bytes without
/// the line are judged random.
fn request_line(payload: &[u8]) -> Option<Finding> {
    let end = payload.windows(2).position(|w| w == b"\r\n")?;
    let mut line = payload[..end].to_vec();
    line.extend_from_slice(b"\r\n\r\n");
    let mut headers = [httparse::EMPTY_HEADER; 1];
    let mut request = httparse::Request::new(&mut headers);
    matches!(request.parse(&line), Ok(httparse::Status::Complete(_)))
        .then_some(Finding::HttpRequest { host: None })
}
