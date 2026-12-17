use crate::{
    crypto::{CipherSuite, EncryptionLevel},
    error::{TlsAlert, TlsError},
};

#[derive(Clone, Debug)]
pub enum HandshakeAction {
    SendCryptoData {
        data: Vec<u8>,
        level: EncryptionLevel,
    },
    InstallHandshakeKeys {
        cipher_suite: CipherSuite,
        read_secret: Vec<u8>,
        write_secret: Vec<u8>,
    },
    InstallApplicationKeys {
        cipher_suite: CipherSuite,
        read_secret: Vec<u8>,
        write_secret: Vec<u8>,
    },
    SetRemoteTransportParameters(Vec<u8>),
    VerifyPeer {
        certificates: Vec<Vec<u8>>,
    },
    HandshakeComplete,
}

pub trait TlsProvider: Send {
    fn start_handshake(
        &mut self,
        local_transport_parameters: &[u8],
    ) -> Result<Vec<HandshakeAction>, TlsError>;

    fn receive_crypto_data(
        &mut self,
        data: &[u8],
        level: EncryptionLevel,
    ) -> Result<Vec<HandshakeAction>, TlsError>;

    fn complete_peer_verification(
        &mut self,
        _result: Result<(), TlsError>,
    ) -> Result<Vec<HandshakeAction>, TlsError> {
        Err(TlsAlert::INTERNAL_ERROR.into())
    }

    fn export_keying_material(
        &mut self,
        _label: &str,
        _context: &[u8],
        _length: usize,
    ) -> Option<Vec<u8>> {
        None
    }
}
