use serde::Serialize;

/// HTTP attributes
#[derive(Debug, Clone, Serialize)]
pub struct HttpEnrich {
    pub method: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub status_code: Option<u16>,
}

/// Try to extract HTTP request or response info from a buffer.
pub fn parse_http(buf: &[u8]) -> Option<HttpEnrich> {
    try_parse_request(buf).or_else(|| try_parse_response(buf))
}

/// Parse an HTTP request
fn try_parse_request(buf: &[u8]) -> Option<HttpEnrich> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);

    match req.parse(buf) {
        Ok(httparse::Status::Complete(_)) => {
            let method = req.method.map(|s| s.to_string());
            let path = req.path.map(|s| s.to_string());
            let host = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("host"))
                .map(|h| String::from_utf8_lossy(h.value).into_owned());

            // Return only when we got meaningful fields
            if method.is_some() || path.is_some() || host.is_some() {
                Some(HttpEnrich {
                    method,
                    path,
                    host,
                    status_code: None,
                })
            } else {
                None
            }
        }
        // Partial parse or error -> treat as no request
        Ok(httparse::Status::Partial) => None,
        Err(_) => None,
    }
}

/// Parse an HTTP response using `httparse`.
fn try_parse_response(buf: &[u8]) -> Option<HttpEnrich> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);

    match resp.parse(buf) {
        Ok(httparse::Status::Complete(_)) => {
            let status_code = resp.code.map(|c| c as u16);
            if status_code.is_some() {
                Some(HttpEnrich {
                    method: None,
                    path: None,
                    host: None,
                    status_code,
                })
            } else {
                None
            }
        }
        Ok(httparse::Status::Partial) => None,
        Err(_) => None,
    }
}
