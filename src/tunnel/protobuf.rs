struct Reader<'a> {
    input: &'a [u8],
}

pub(super) enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Other,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for index in 0..10 {
            let (&byte, rest) = self.input.split_first()?;
            self.input = rest;
            value |= u64::from(byte & 0x7F) << (7 * index);
            if byte < 0x80 {
                return Some(value);
            }
        }
        None
    }

    fn field(&mut self) -> Option<Option<(u64, Value<'a>)>> {
        if self.input.is_empty() {
            return Some(None);
        }
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 {
            return None;
        }
        let value = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.input = self.input.get(8..)?;
                Value::Other
            }
            2 => {
                let length = usize::try_from(self.varint()?).ok()?;
                let (bytes, rest) = (self.input.get(..length)?, self.input.get(length..)?);
                self.input = rest;
                Value::Bytes(bytes)
            }
            5 => {
                self.input = self.input.get(4..)?;
                Value::Other
            }
            _ => return None,
        };
        Some(Some((number, value)))
    }
}

/// Decodes a message, calling `visit` for each field with a well-typed value.
pub(super) fn fields<'a>(
    input: &'a [u8],
    mut visit: impl FnMut(u64, Value<'a>) -> Option<()>,
) -> Option<()> {
    let mut reader = Reader { input };
    while let Some((number, value)) = reader.field()? {
        visit(number, value)?;
    }
    Some(())
}
