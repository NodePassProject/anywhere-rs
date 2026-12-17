mod handshake;

use bytes::Bytes;

use crate::models::HttpUpgradeConfiguration;
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::{Result, Traced, Wire};
pub(super) use handshake::Upgrade;

pub async fn connect(
    transport: AnyByteTransport,
    settings: &HttpUpgradeConfiguration,
    fallback_host: &str,
    initial_data: Bytes,
) -> Result<AnyByteTransport> {
    let stream = Upgrade::Http(settings)
        .perform(transport, fallback_host)
        .await?;
    if !initial_data.is_empty() {
        stream
            .send(initial_data)
            .await
            .inspect_err(|_| stream.cancel())
            .traced(Wire::Vless, "handshake", None)?;
    }
    Ok(stream)
}
