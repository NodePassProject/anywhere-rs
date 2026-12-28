use std::future::Future;

pub trait TlsEnvironment: Send + Sync {
    fn allows_insecure(&self) -> bool;

    fn verify_certificate_chain(
        &self,
        chain: &[Vec<u8>],
        server_name: &str,
    ) -> std::result::Result<(), String>;

    fn ech_config_list(&self, server_name: &str) -> impl Future<Output = Option<Vec<u8>>> + Send;
}
