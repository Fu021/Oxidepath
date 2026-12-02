use std::{collections::HashMap, io};

use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{HEADER_LEN, WASTE, append_frame};

const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

pub(super) struct Scheme {
    pub(super) checksum: String,
    stop: u32,
    sizes: HashMap<u32, Vec<Size>>,
}

enum Size {
    Check,
    Range(u16, u16),
}

impl Size {
    fn parse(text: &str) -> Option<Self> {
        if text == "c" {
            return Some(Self::Check);
        }
        let (low, high) = text.split_once('-')?;
        let (low, high) = (low.parse::<u16>().ok()?, high.parse::<u16>().ok()?);
        if low == 0 || high == 0 {
            return None;
        }
        Some(Self::Range(low.min(high), low.max(high)))
    }

    fn sample(&self) -> Option<usize> {
        match *self {
            Self::Check => None,
            Self::Range(low, high) if low == high => Some(usize::from(low)),
            Self::Range(low, high) => Some(usize::from(rand::random_range(low..high))),
        }
    }
}

impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).expect("valid AnyTLS default padding")
    }
}

impl Scheme {
    pub(super) fn parse(raw: &[u8]) -> Option<Self> {
        let entries: HashMap<_, _> = std::str::from_utf8(raw)
            .ok()?
            .split('\n')
            .filter_map(|line| line.split_once('='))
            .collect();
        let stop = entries.get("stop")?.parse().ok()?;
        let sizes = entries
            .iter()
            .filter_map(|(index, sizes)| {
                Some((
                    index.parse().ok()?,
                    sizes.split(',').filter_map(Size::parse).collect(),
                ))
            })
            .collect();
        Some(Self {
            checksum: format!("{:x}", md5::compute(raw)),
            stop,
            sizes,
        })
    }

    pub(super) fn auth_len(&self) -> usize {
        self.sizes
            .get(&0)
            .and_then(|sizes| sizes.first()?.sample())
            .unwrap_or_default()
    }

    pub(super) async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        index: u32,
        mut packet: Vec<u8>,
    ) -> io::Result<()> {
        if index < self.stop
            && let Some(sizes) = self.sizes.get(&index)
        {
            let mut written = 0;
            for size in sizes {
                let remaining = packet.len() - written;
                let Some(size) = size.sample() else {
                    if remaining == 0 {
                        break;
                    }
                    continue;
                };
                if remaining > size {
                    write_record(writer, &packet[written..written + size]).await?;
                    written += size;
                } else if remaining > 0 {
                    if let Some(padding) = size.checked_sub(remaining + HEADER_LEN)
                        && padding != 0
                    {
                        append_frame(&mut packet, WASTE, 0, &vec![0; padding]);
                    }
                    write_record(writer, &packet[written..]).await?;
                    written = packet.len();
                } else {
                    let mut padding = Vec::with_capacity(HEADER_LEN + size);
                    append_frame(&mut padding, WASTE, 0, &vec![0; size]);
                    write_record(writer, &padding).await?;
                }
            }
            packet.drain(..written);
        }
        if !packet.is_empty() {
            write_record(writer, &packet).await?;
        }
        Ok(())
    }
}

pub(super) async fn write_record(
    writer: &mut (impl AsyncWrite + Unpin),
    record: &[u8],
) -> io::Result<()> {
    writer.write_all(record).await?;
    writer.flush().await
}
