use std::borrow::Cow;

use super::Verdict;

pub(super) const HANDSHAKE_HEADER: usize = 4;
const RECORD_HEADER: usize = 5;
const MAX_PLAINTEXT: usize = 1 << 14;
const CLIENT_HELLO: u8 = 1;

/// 从 TLS 记录中找出 SNI。记录不必完整，`server_name` 字段到齐即可判定。
pub(crate) fn sniff(data: &[u8]) -> Verdict {
    let mut hello = Cow::Borrowed(&data[..0]);
    let mut offset = 0;
    loop {
        let start = offset + RECORD_HEADER;
        let Some(&[kind, major, _, high, low]) = data.get(offset..start) else {
            return Verdict::Need(start);
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        if kind != 22 || major != 3 || length == 0 || length > MAX_PLAINTEXT {
            return Verdict::Reject;
        }
        let end = start + length;
        let available = &data[start..end.min(data.len())];
        if offset == 0 {
            hello = Cow::Borrowed(available);
        } else {
            hello.to_mut().extend_from_slice(available);
        }
        match client_hello(&hello) {
            // 把 ClientHello 里还缺的长度换算回线路上的长度，不越过当前记录的边界。
            Verdict::Need(length) if data.len() < end => {
                let missing = (length - hello.len()).min(end - data.len());
                return Verdict::Need(data.len() + missing);
            }
            Verdict::Need(_) => offset = end,
            verdict => return verdict,
        }
    }
}

pub(super) fn hello_size(header: &[u8; HANDSHAKE_HEADER]) -> Option<usize> {
    (header[0] == CLIENT_HELLO).then(|| {
        HANDSHAKE_HEADER
            + ((header[1] as usize) << 16 | (header[2] as usize) << 8 | header[3] as usize)
    })
}

/// 判定一段 ClientHello 前缀，含四字节握手头。
pub(super) fn client_hello(data: &[u8]) -> Verdict {
    match (Hello {
        data,
        size: 0,
        offset: 0,
    })
    .server_name()
    {
        Ok(name) => Verdict::Host(String::from_utf8_lossy(name).into_owned()),
        Err(verdict) => verdict,
    }
}

struct Hello<'a> {
    data: &'a [u8],
    size: usize,
    offset: usize,
}

impl<'a> Hello<'a> {
    /// 取接下来的 `length` 字节。超出声明的消息长度时拒绝，只是尚未收到时要求更多数据。
    fn take(&mut self, length: usize) -> Result<&'a [u8], Verdict> {
        let end = self.offset + length;
        if end > self.size {
            return Err(Verdict::Reject);
        }
        let bytes = self.data.get(self.offset..end).ok_or(Verdict::Need(end))?;
        self.offset = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<usize, Verdict> {
        Ok(usize::from(self.take(1)?[0]))
    }

    fn short(&mut self) -> Result<usize, Verdict> {
        let bytes = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    }

    fn server_name(&mut self) -> Result<&'a [u8], Verdict> {
        match self.data.first() {
            None => return Err(Verdict::Need(1)),
            Some(&CLIENT_HELLO) => {}
            Some(_) => return Err(Verdict::Reject),
        }
        let header = self
            .data
            .first_chunk()
            .ok_or(Verdict::Need(HANDSHAKE_HEADER))?;
        self.size = hello_size(header).ok_or(Verdict::Reject)?;
        self.data = &self.data[..self.data.len().min(self.size)];
        self.offset = HANDSHAKE_HEADER;

        // 版本与随机数，连同会话标识的长度字节一起等待。
        let session = usize::from(self.take(2 + 32 + 1)?[34]);
        if session > 32 {
            return Err(Verdict::Reject);
        }
        self.take(session)?;
        let ciphers = self.short()?;
        if ciphers % 2 == 1 {
            return Err(Verdict::Reject);
        }
        self.take(ciphers)?;
        let compression = self.byte()?;
        self.take(compression)?;
        let extensions = self.short()?;
        if self.offset + extensions != self.size {
            return Err(Verdict::Reject);
        }

        while self.offset < self.size {
            let header = self.take(4)?;
            let kind = u16::from_be_bytes([header[0], header[1]]);
            let end = self.offset + usize::from(u16::from_be_bytes([header[2], header[3]]));
            if end > self.size {
                return Err(Verdict::Reject);
            }
            if kind != 0 {
                // 最后一个扩展不是 SNI 时，后面的数据改变不了结论。
                if end == self.size {
                    return Err(Verdict::Reject);
                }
                self.take(end - self.offset)?;
                continue;
            }
            if end - self.offset < 2 {
                return Err(Verdict::Reject);
            }
            let names = self.short()?;
            if self.offset + names != end {
                return Err(Verdict::Reject);
            }
            while self.offset < end {
                let entry = self.take(3)?;
                let length = usize::from(u16::from_be_bytes([entry[1], entry[2]]));
                if self.offset + length > end {
                    return Err(Verdict::Reject);
                }
                let name = self.take(length)?;
                if entry[0] == 0 {
                    // RFC 6066 不允许末尾的点。
                    return if name.ends_with(b".") {
                        Err(Verdict::Reject)
                    } else {
                        Ok(name)
                    };
                }
            }
        }
        Err(Verdict::Reject)
    }
}
