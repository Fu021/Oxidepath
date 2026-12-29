//! Android's installed packages and their user IDs, read from the list the package manager keeps
//! in `/data/system/packages.xml`. Since Android 12 the file is binary XML.

use std::{
    collections::HashMap,
    fs, io,
    sync::{Arc, Mutex},
    time::SystemTime,
};

const LIST: &str = "/data/system/packages.xml";
const BINARY_MAGIC: &[u8] = b"ABX\0";
/// Every Android user owns this many user IDs.
pub(crate) const USER_RANGE: u32 = 100_000;

#[derive(Default)]
pub(crate) struct Packages {
    ids: HashMap<String, u32>,
    shared_ids: HashMap<String, u32>,
    names: HashMap<u32, String>,
    shared_names: HashMap<u32, String>,
}

impl Packages {
    /// Reads the list again only after the package manager replaced it.
    pub(crate) fn load() -> io::Result<Arc<Self>> {
        static LOADED: Mutex<Option<(SystemTime, Arc<Packages>)>> = Mutex::new(None);
        let modified = fs::metadata(LIST)?.modified()?;
        let mut loaded = LOADED.lock().unwrap();
        if let Some((time, packages)) = &*loaded
            && *time == modified
        {
            return Ok(Arc::clone(packages));
        }
        let packages = Arc::new(Self::parse(&fs::read(LIST)?)?);
        *loaded = Some((modified, Arc::clone(&packages)));
        Ok(packages)
    }

    pub(crate) fn parse(data: &[u8]) -> io::Result<Self> {
        let mut packages = Self::default();
        match data.strip_prefix(BINARY_MAGIC) {
            Some(data) => read_binary(data, |element, attributes| {
                packages.add(element, attributes)
            })?,
            None => read_text(data, |element, attributes| {
                packages.add(element, attributes)
            })?,
        }
        Ok(packages)
    }

    fn add(&mut self, element: &str, attributes: &[(String, String)]) -> io::Result<()> {
        let shared = match element {
            "package" => false,
            "shared-user" => true,
            _ => return Ok(()),
        };
        let mut name = "";
        let mut id = 0;
        for (key, value) in attributes {
            match key.as_str() {
                "name" => name = value,
                "userId" => id = parse_id(value)?,
                "sharedUserId" if !shared => id = parse_id(value)?,
                _ => {}
            }
        }
        if name.is_empty() && id == 0 {
            return Ok(());
        }
        if shared {
            self.shared_ids.insert(name.to_owned(), id);
            self.shared_names.insert(id, name.to_owned());
        } else {
            self.ids.insert(name.to_owned(), id);
            self.names.entry(id).or_insert_with(|| name.to_owned());
        }
        Ok(())
    }

    pub(crate) fn id(&self, name: &str) -> Option<u32> {
        self.ids.get(name).copied()
    }

    pub(crate) fn shared_id(&self, name: &str) -> Option<u32> {
        self.shared_ids.get(name).copied()
    }

    /// The package that runs as the user ID. Packages sharing an ID go by their shared name.
    pub(crate) fn name(&self, uid: u32) -> Option<&str> {
        let id = uid % USER_RANGE;
        self.shared_names
            .get(&id)
            .or_else(|| self.names.get(&id))
            .map(String::as_str)
    }
}

fn parse_id(value: &str) -> io::Result<u32> {
    value
        .parse()
        .map_err(|_| invalid(format!("invalid package user ID {value:?}")))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

type Attributes = [(String, String)];

/// Reports the start tags of the plain XML that older systems write.
fn read_text(
    data: &[u8],
    mut element: impl FnMut(&str, &Attributes) -> io::Result<()>,
) -> io::Result<()> {
    let text = String::from_utf8_lossy(data);
    let mut rest = &*text;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        if let Some(comment) = rest.strip_prefix("!--") {
            let end = comment
                .find("-->")
                .ok_or_else(|| invalid("unclosed comment"))?;
            rest = &comment[end + 3..];
            continue;
        }
        if rest.starts_with(['/', '?', '!']) {
            continue;
        }
        let end = rest
            .find(|character: char| character.is_whitespace() || matches!(character, '/' | '>'))
            .ok_or_else(|| invalid("unclosed element"))?;
        let name = &rest[..end];
        rest = &rest[end..];
        let mut attributes = Vec::new();
        loop {
            rest = rest.trim_start_matches(|character: char| {
                character.is_whitespace() || character == '/'
            });
            if let Some(after) = rest.strip_prefix('>') {
                rest = after;
                break;
            }
            let (key, value) = rest
                .split_once('=')
                .ok_or_else(|| invalid("unclosed element"))?;
            let value = value.trim_start();
            let quote = value
                .chars()
                .next()
                .filter(|quote| matches!(quote, '"' | '\''))
                .ok_or_else(|| invalid("unquoted attribute"))?;
            let (value, after) = value[1..]
                .split_once(quote)
                .ok_or_else(|| invalid("unclosed attribute"))?;
            attributes.push((key.trim_end().to_owned(), unescape(value)));
            rest = after;
        }
        element(name, &attributes)?;
    }
    Ok(())
}

fn unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Reports the start tags of Android's binary XML.
fn read_binary(
    data: &[u8],
    mut element: impl FnMut(&str, &Attributes) -> io::Result<()>,
) -> io::Result<()> {
    const END_DOCUMENT: u8 = 1;
    const START_TAG: u8 = 2;
    const END_TAG: u8 = 3;
    const ATTRIBUTE: u8 = 15;

    let mut reader = Binary {
        data,
        names: Vec::new(),
    };
    while let Some(&[event]) = reader.data.first_chunk() {
        reader.data = &reader.data[1..];
        match event & 0xf {
            0 => {}
            END_DOCUMENT => break,
            START_TAG => {
                let name = reader.interned()?;
                let mut attributes = Vec::new();
                while let Some(&event) = reader.data.first()
                    && event & 0xf == ATTRIBUTE
                {
                    reader.data = &reader.data[1..];
                    attributes.push((reader.interned()?, reader.value(event >> 4)?));
                }
                element(&name, &attributes)?;
            }
            END_TAG => {
                reader.interned()?;
            }
            4..=10 => {
                reader.bytes()?;
            }
            other => return Err(invalid(format!("unknown token type {other}"))),
        }
    }
    Ok(())
}

struct Binary<'a> {
    data: &'a [u8],
    names: Vec<String>,
}

impl<'a> Binary<'a> {
    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let (taken, rest) = self
            .data
            .split_at_checked(length)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        self.data = rest;
        Ok(taken)
    }

    fn short(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let length = self.short()?;
        self.take(length.into())
    }

    fn text(&mut self) -> io::Result<String> {
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }

    /// Text that is spelled out once and referred to by number afterwards.
    fn interned(&mut self) -> io::Result<String> {
        const NEW: u16 = u16::MAX;
        let number = self.short()?;
        if number != NEW {
            return self
                .names
                .get(usize::from(number))
                .cloned()
                .ok_or_else(|| invalid("invalid interned reference"));
        }
        let text = self.text()?;
        if self.names.len() < usize::from(NEW) {
            self.names.push(text.clone());
        }
        Ok(text)
    }

    /// Only text and integers matter here. Everything else is skipped.
    fn value(&mut self, kind: u8) -> io::Result<String> {
        Ok(match kind {
            2 => self.text()?,
            3 => self.interned()?,
            6 => i32::from_be_bytes(self.take(4)?.try_into().unwrap()).to_string(),
            8 => i64::from_be_bytes(self.take(8)?.try_into().unwrap()).to_string(),
            1 | 12 | 13 => String::new(),
            4 | 5 => {
                self.bytes()?;
                String::new()
            }
            7 | 10 => {
                self.take(4)?;
                String::new()
            }
            9 | 11 => {
                self.take(8)?;
                String::new()
            }
            _ => return Err(invalid(format!("unexpected attribute type {kind}"))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Packages;

    fn check(packages: &Packages) {
        assert_eq!(packages.id("org.example.app"), Some(10_123));
        assert_eq!(packages.id("org.example.part"), Some(10_050));
        assert_eq!(packages.id("missing"), None);
        assert_eq!(packages.shared_id("org.example.shared"), Some(10_050));
        assert_eq!(packages.name(10_123), Some("org.example.app"));
        assert_eq!(packages.name(1_010_123), Some("org.example.app"));
        assert_eq!(packages.name(10_050), Some("org.example.shared"));
        assert_eq!(packages.name(10_999), None);
    }

    #[test]
    fn reads_the_plain_package_list() {
        let packages = Packages::parse(
            br#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<packages>
    <!-- <package name="org.example.hidden" userId="1" /> -->
    <package name="org.example.app" codePath="/data/app/a&amp;b" userId="10123">
        <sigs count="1"><cert index="0" /></sigs>
    </package>
    <package name="org.example.part" sharedUserId="10050"/>
    <shared-user name="org.example.shared" userId="10050"></shared-user>
</packages>"#,
        )
        .unwrap();
        check(&packages);
        assert_eq!(packages.id("org.example.hidden"), None);
    }

    #[test]
    fn reads_the_binary_package_list() {
        let new = |text: &str| {
            let mut bytes = vec![0xff, 0xff];
            bytes.extend((text.len() as u16).to_be_bytes());
            bytes.extend(text.as_bytes());
            bytes
        };
        let plain = |text: &str| new(text)[2..].to_vec();
        let integer = |value: i32| value.to_be_bytes().to_vec();
        let data = [
            b"ABX\0\x10".to_vec(),
            // <packages>: name 0.
            [vec![0x32], new("packages")].concat(),
            // <package name="org.example.app" flags="-1" userId="10123">: names 1 to 4.
            [vec![0x32], new("package")].concat(),
            [vec![0x2f], new("name"), plain("org.example.app")].concat(),
            [vec![0x8f], new("flags"), vec![0xff; 8]].concat(),
            [vec![0x6f], new("userId"), integer(10_123)].concat(),
            vec![0x33, 0, 1],
            // Text between the elements.
            [vec![0x24], plain("\n")].concat(),
            // <package name="org.example.part" system="true" sharedUserId="10050">
            vec![0x32, 0, 1],
            [vec![0x2f, 0, 2], plain("org.example.part")].concat(),
            [vec![0xcf], new("system")].concat(),
            [vec![0x6f], new("sharedUserId"), integer(10_050)].concat(),
            vec![0x33, 0, 1],
            // <shared-user name="org.example.shared" userId="10050">
            [vec![0x32], new("shared-user")].concat(),
            [vec![0x2f, 0, 2], plain("org.example.shared")].concat(),
            [vec![0x6f, 0, 4], integer(10_050)].concat(),
            vec![0x33, 0, 7],
            vec![0x33, 0, 0],
            vec![0x11],
        ]
        .concat();
        check(&Packages::parse(&data).unwrap());
        assert!(Packages::parse(&data[..40]).is_err());
    }
}
