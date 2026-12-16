//! The fields of a ClientHello that the SNI check and fingerprints use.

use super::Reader;

const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const MALFORMED: &str = "malformed ClientHello";

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

/// A parsed ClientHello, in wire order.
#[derive(Debug, Clone, Default)]
pub struct ClientHello {
    /// `legacy_version`.
    pub version: u16,
    /// Cipher suites.
    pub ciphers: Vec<u16>,
    /// Extension types.
    pub extensions: Vec<u16>,
    /// Server name (`host_name`), if present.
    pub sni: Option<String>,
    /// Supported groups (elliptic curves).
    pub groups: Vec<u16>,
    /// EC point formats.
    pub point_formats: Vec<u8>,
    /// Signature algorithms.
    pub signature_algorithms: Vec<u16>,
    /// ALPN protocol names.
    pub alpn: Vec<Vec<u8>>,
    /// Versions from the `supported_versions` extension.
    pub supported_versions: Vec<u16>,
}

impl ClientHello {
    /// Parses a handshake message that must be a complete ClientHello.
    ///
    /// # Errors
    /// Returns a short reason when the message is not a well-formed
    /// ClientHello or continues past `message`.
    pub fn parse(message: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader::new(message);
        if r.u8() != Some(HANDSHAKE_CLIENT_HELLO) {
            return Err("handshake is not a ClientHello");
        }
        let len = r.u24().ok_or(MALFORMED)?;
        let mut body = Reader::new(r.take(len).ok_or("ClientHello is split across records")?);
        let mut hello = Self { version: body.u16().ok_or(MALFORMED)?, ..Self::default() };
        body.take(32).ok_or(MALFORMED)?; // random
        let sid = usize::from(body.u8().ok_or(MALFORMED)?);
        body.take(sid).ok_or(MALFORMED)?;
        let suites = usize::from(body.u16().ok_or(MALFORMED)?);
        hello.ciphers = u16s(body.take(suites).ok_or(MALFORMED)?).ok_or(MALFORMED)?;
        let comp = usize::from(body.u8().ok_or(MALFORMED)?);
        body.take(comp).ok_or(MALFORMED)?;
        let Some(ext_len) = body.u16() else {
            return Ok(hello);
        };
        let mut exts = Reader::new(body.take(usize::from(ext_len)).ok_or(MALFORMED)?);
        while !exts.is_empty() {
            let kind = exts.u16().ok_or(MALFORMED)?;
            let len = usize::from(exts.u16().ok_or(MALFORMED)?);
            let data = exts.take(len).ok_or(MALFORMED)?;
            hello.extensions.push(kind);
            hello.extension(kind, data).ok_or(MALFORMED)?;
        }
        Ok(hello)
    }

    fn extension(&mut self, kind: u16, data: &[u8]) -> Option<()> {
        let mut r = Reader::new(data);
        match kind {
            EXT_SERVER_NAME => self.sni = Some(server_name(data)?),
            EXT_SUPPORTED_GROUPS => {
                let n = usize::from(r.u16()?);
                self.groups = u16s(r.take(n)?)?;
            }
            EXT_POINT_FORMATS => {
                let n = usize::from(r.u8()?);
                self.point_formats = r.take(n)?.to_vec();
            }
            EXT_SIGNATURE_ALGORITHMS => {
                let n = usize::from(r.u16()?);
                self.signature_algorithms = u16s(r.take(n)?)?;
            }
            EXT_ALPN => {
                let n = usize::from(r.u16()?);
                let mut list = Reader::new(r.take(n)?);
                while !list.is_empty() {
                    let len = usize::from(list.u8()?);
                    self.alpn.push(list.take(len)?.to_vec());
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                let n = usize::from(r.u8()?);
                self.supported_versions = u16s(r.take(n)?)?;
            }
            _ => {}
        }
        Some(())
    }
}

fn u16s(bytes: &[u8]) -> Option<Vec<u16>> {
    bytes
        .len()
        .is_multiple_of(2)
        .then(|| bytes.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

fn server_name(data: &[u8]) -> Option<String> {
    let mut r = Reader::new(data);
    let list_len = usize::from(r.u16()?);
    let mut list = Reader::new(r.take(list_len)?);
    if list.u8()? != 0 {
        return None; // only host_name is defined
    }
    let name_len = usize::from(list.u16()?);
    let name = list.take(name_len)?;
    String::from_utf8(name.to_vec()).ok()
}
