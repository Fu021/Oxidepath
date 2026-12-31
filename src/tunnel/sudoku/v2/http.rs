//! httpht 的上行和下行各自编号。路径只决定请求属于哪个连接，用户身份仍由
//! 内层 tsudoku 握手验证。使用与节点配置一致的服务器公钥文本派生路径标记。
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;

use super::codec::{Key, mac};

pub(crate) const PUSH: usize = 256 << 10;
pub(crate) const WINDOW: u32 = 16;
pub(crate) type Id = [u8; 16];
pub(crate) struct Paths(Key);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Token {
    pub id: Id,
    pub pull: bool,
    pub seq: u32,
}

impl Paths {
    pub(crate) fn new(public: &str) -> Self {
        let mut hash = Sha256::new();
        Digest::update(&mut hash, b"tsudoku httpht");
        Digest::update(&mut hash, public.as_bytes());
        Self(hash.finalize().into())
    }
    fn apply(&self, bytes: &mut [u8]) {
        let mut xof = Shake256::default();
        xof.update(&self.0);
        xof.update(&bytes[..12]);
        let mut mask = [0u8; 21];
        xof.finalize_xof().read(&mut mask);
        for (b, m) in bytes[12..33].iter_mut().zip(mask) {
            *b ^= m;
        }
    }
    pub(crate) fn encode(&self, token: Token) -> String {
        let mut bytes = [0u8; 56];
        rand::fill(&mut bytes[..]);
        bytes[12..28].copy_from_slice(&token.id);
        bytes[28] = u8::from(token.pull);
        bytes[29..33].copy_from_slice(&token.seq.to_be_bytes());
        self.apply(&mut bytes);
        let tag = mac(&self.0, &[&bytes[..33]]);
        bytes[33..41].copy_from_slice(&tag[..8]);
        let len = 41 + usize::from(rand::random::<u8>() & 15);
        format!("/{}", URL.encode(&bytes[..len]))
    }
    pub(crate) fn decode(&self, path: &str) -> Option<Token> {
        let last = path.trim_end_matches('/').rsplit('/').next()?;
        if !(55..=75).contains(&last.len()) {
            return None;
        }
        let mut bytes = URL.decode(last).ok()?;
        if !(41..=56).contains(&bytes.len())
            || !bool::from(mac(&self.0, &[&bytes[..33]])[..8].ct_eq(&bytes[33..41]))
        {
            return None;
        }
        self.apply(&mut bytes);
        let id = bytes[12..28].try_into().ok()?;
        let pull = match bytes[28] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let seq = u32::from_be_bytes(bytes[29..33].try_into().ok()?);
        Some(Token { id, pull, seq })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_preserves_id_direction_and_sequence() {
        let paths = Paths::new("test");
        for pull in [false, true] {
            let token = Token {
                id: [9; 16],
                pull,
                seq: 0xf1234567,
            };
            let path = paths.encode(token);
            assert_eq!(paths.decode(&format!("/test{path}")), Some(token));
            assert!(Paths::new("other").decode(&path).is_none());
            assert!(paths.decode(&path[..42]).is_none());
        }
    }
}
