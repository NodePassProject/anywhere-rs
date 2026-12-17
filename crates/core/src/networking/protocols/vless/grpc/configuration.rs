use serde::{Deserialize, Serialize};

pub const DEFAULT_SERVICE_NAME: &str = "xray.transport.internet.grpc.encoding.GRPCService";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GrpcConfiguration {
    pub service_name: String,
    pub authority: String,
    pub multi_mode: bool,
    pub user_agent: String,
    pub initial_windows_size: i32,
    pub idle_timeout: i32,
    pub health_check_timeout: i32,
    pub permit_without_stream: bool,
}

impl GrpcConfiguration {
    pub fn resolved_authority<'a>(
        &'a self,
        tls_server_name: Option<&'a str>,
        reality_server_name: Option<&'a str>,
        server_address: &'a str,
    ) -> &'a str {
        [
            Some(self.authority.as_str()),
            tls_server_name,
            reality_server_name,
        ]
        .into_iter()
        .flatten()
        .find(|name| !name.is_empty())
        .unwrap_or(server_address)
    }

    pub fn resolved_path(&self) -> String {
        let name = if self.service_name.is_empty() {
            DEFAULT_SERVICE_NAME
        } else {
            &self.service_name
        };
        let Some(custom) = name.strip_prefix('/') else {
            let stream = if self.multi_mode { "TunMulti" } else { "Tun" };
            return format!("/{}/{stream}", url_path_escape(name));
        };
        let (service, ending) = custom.rsplit_once('/').unwrap_or(("", custom));
        let mut streams = ending.split('|');
        let first = streams.next().unwrap_or_default();
        let stream = if self.multi_mode {
            streams.next().unwrap_or(first)
        } else {
            first
        };
        let service: Vec<String> = service.split('/').map(url_path_escape).collect();
        let service = service.join("/");
        if service.is_empty() {
            format!("/{}", url_path_escape(stream))
        } else {
            format!("/{service}/{}", url_path_escape(stream))
        }
    }
}

fn url_path_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                escaped.push(char::from(byte));
            }
            _ => escaped.push_str(&format!("%{byte:02X}")),
        }
    }
    escaped
}
