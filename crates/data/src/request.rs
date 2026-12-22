use url::{ParseError, Url};

use crate::{DataError, ajson};

pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: u32 = 5;
const HWID_HEADER: &str = "x-hwid";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub redirects: u32,
}

impl DownloadRequest {
    pub fn subscription(url: &str, hwid: Option<&str>) -> Result<Self, DataError> {
        let mut request = Self::to(url)?;
        let mut header = |name: &str, value: &str| {
            request.headers.push((name.to_owned(), value.to_owned()));
        };
        header("user-agent", "Anywhere/3.0 clash-verge/v2.6.0");
        header("x-anywhere-format", ajson::FORMAT_HEADER_VALUE);
        if let Some(hwid) = hwid {
            header(HWID_HEADER, hwid);
        }
        Ok(request)
    }

    pub fn rule_set(url: &str) -> Result<Self, DataError> {
        Self::to_file(url, ".arrs")
    }

    pub fn module(url: &str) -> Result<Self, DataError> {
        Self::to_file(url, ".amod")
    }

    fn to(url: &str) -> Result<Self, DataError> {
        Ok(Self {
            url: http_url(Url::parse(url.trim()))?.into(),
            headers: Vec::new(),
            redirects: 0,
        })
    }

    fn to_file(url: &str, extension: &str) -> Result<Self, DataError> {
        let request = Self::to(url)?;
        let path = request.parsed()?.path().to_ascii_lowercase();
        if path.ends_with(extension) {
            Ok(request)
        } else {
            Err(DataError::InvalidUrl)
        }
    }

    fn parsed(&self) -> Result<Url, DataError> {
        Url::parse(&self.url).map_err(|_| DataError::InvalidUrl)
    }

    pub fn host(&self) -> Option<String> {
        self.parsed().ok()?.host_str().map(str::to_owned)
    }

    pub fn file_name(&self) -> Option<String> {
        let url = self.parsed().ok()?;
        let segment = url.path_segments()?.next_back()?.to_owned();
        let name = percent_encoding::percent_decode_str(&segment)
            .decode_utf8()
            .map_or(segment.clone(), Into::into);
        let stem = name
            .rsplit_once('.')
            .map_or(name.as_str(), |(stem, _)| stem);
        if stem.is_empty() {
            self.host()
        } else {
            Some(stem.to_owned())
        }
    }

    pub fn next(&self, status: u16, location: Option<&str>) -> Result<Option<Self>, DataError> {
        match status {
            200..=299 => return Ok(None),
            301 | 302 | 303 | 307 | 308 => {}
            _ => return Err(DataError::HttpStatus(status)),
        }
        if self.redirects == MAX_REDIRECTS {
            return Err(DataError::TooManyRedirects);
        }
        let current = self.parsed()?;
        let location = location.ok_or(DataError::InvalidResponse)?;
        let next = http_url(current.join(location.trim()))?;
        let mut headers = self.headers.clone();
        if next.origin() != current.origin() {
            headers.retain(|(name, _)| name != HWID_HEADER);
        }
        Ok(Some(Self {
            url: next.into(),
            headers,
            redirects: self.redirects + 1,
        }))
    }
}

fn http_url(url: Result<Url, ParseError>) -> Result<Url, DataError> {
    let mut url = url.map_err(|_| DataError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https") || url.port() == Some(0) {
        return Err(DataError::InvalidUrl);
    }
    url.set_fragment(None);
    url.set_username("")
        .and_then(|()| url.set_password(None))
        .map_err(|()| DataError::InvalidUrl)?;
    Ok(url)
}
