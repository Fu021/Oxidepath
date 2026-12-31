//! 控制器 JSON 的结构字段按收到的次序匹配，字段名不区分 ASCII 大小写。
//! 不能先解到普通映射，否则同名键会被合并，不同大小写的键也可能被重排。
use std::{collections::HashMap, fmt};

use serde::Deserializer;
use serde::de::{Error, MapAccess, Visitor};
use serde_json::{Map, Value, value::RawValue};

use crate::config::SettingsPatch;

struct Object<F>(F);

impl<'de, F> Visitor<'de> for Object<F>
where
    F: FnMut(String, &'de RawValue) -> serde_json::Result<()>,
{
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<(), M::Error> {
        while let Some((key, value)) = map.next_entry()? {
            self.0(key, value).map_err(M::Error::custom)?;
        }
        Ok(())
    }
}

fn fields<'a>(
    body: &'a [u8],
    apply: impl FnMut(String, &'a RawValue) -> serde_json::Result<()>,
) -> serde_json::Result<()> {
    let mut input = serde_json::Deserializer::from_slice(body);
    input.deserialize_map(Object(apply))?;
    input.end()
}

// 重载和选择组请求都只有字符串字段。null 不会清空前面已经读到的字符串。
pub(super) fn strings<const N: usize>(
    body: &[u8],
    names: [&str; N],
) -> serde_json::Result<[String; N]> {
    let mut values = std::array::from_fn(|_| String::new());
    if body.trim_ascii() == b"null" {
        return Ok(values);
    }
    fields(body, |key, raw| {
        if let Some(index) = names.iter().position(|n| n.eq_ignore_ascii_case(&key))
            && let Some(text) = serde_json::from_str(raw.get())?
        {
            values[index] = text;
        }
        Ok(())
    })?;
    Ok(values)
}

pub(super) fn member(body: &[u8]) -> serde_json::Result<String> {
    strings(body, ["name"]).map(|[name]| name)
}

pub(super) fn rules(body: &[u8]) -> serde_json::Result<HashMap<i64, bool>> {
    let mut values = HashMap::new();
    if body.trim_ascii() != b"null" {
        fields(body, |key, raw| {
            let index = key.parse::<i64>().map_err(serde_json::Error::custom)?;
            let flag = serde_json::from_str::<Option<bool>>(raw.get())?.unwrap_or_default();
            values.insert(index, flag);
            Ok(())
        })?;
    }
    Ok(values)
}

// Go 解码重复的数组时复用切片。若一次更新先缩短再加长，超出中间长度的
// 位置仍可能被后面的 null 引用。只在缩短时保留这些位置，不读取运行中的配置。
#[derive(Default)]
struct TunLists(HashMap<String, Vec<Value>>);

impl TunLists {
    fn restore(&mut self, key: &str, old: Option<&Value>, value: &mut Value) {
        let numeric = match key {
            "include-uid" | "exclude-uid" | "include-android-user" => true,
            "dns-hijack"
            | "route-address-set"
            | "route-exclude-address-set"
            | "include-interface"
            | "exclude-interface"
            | "include-uid-range"
            | "exclude-uid-range"
            | "include-package"
            | "exclude-package"
            | "include-mac-address"
            | "exclude-mac-address" => false,
            _ => return,
        };
        let Some(items) = value.as_array_mut().filter(|items| !items.is_empty()) else {
            self.0.remove(key);
            return;
        };
        let prev = old.and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
        for (i, item) in items.iter_mut().enumerate() {
            if item.is_null() {
                *item = prev
                    .get(i)
                    .or_else(|| self.0.get(key)?.get(i))
                    .cloned()
                    .unwrap_or_else(|| {
                        if numeric {
                            Value::from(0)
                        } else {
                            Value::String(String::new())
                        }
                    });
            }
        }
        if prev.len() > items.len() {
            let saved = self.0.entry(key.to_owned()).or_default();
            if saved.len() < prev.len() {
                saved.resize(prev.len(), Value::Null);
            }
            saved[items.len()..prev.len()].clone_from_slice(&prev[items.len()..]);
        }
    }
}

// 只折叠结构字段。tuic-server.users 等用户映射里的键和值必须保留原样。
// 遇到重复字段时先单独校验旧值，类型错误会让整次更新失败。
fn patch_fields(
    body: &[u8],
    parent: Option<&str>,
    out: &mut Map<String, Value>,
    lists: &mut TunLists,
) -> serde_json::Result<()> {
    fields(body, |mut key, raw| {
        key.make_ascii_lowercase();
        // 两个旧字段仍参与类型检查，但固定版已不使用它们更新监听器。
        if parent.is_none() && matches!(key.as_str(), "tcptun-config" | "udptun-config") {
            serde_json::from_str::<Option<String>>(raw.get())?;
            return Ok(());
        }
        // tun 和 tuic-server 的 enable 是普通布尔值，null 不覆盖之前的值。
        if parent.is_some() && key == "enable" && raw.get() == "null" {
            return Ok(());
        }
        if parent.is_none()
            && matches!(key.as_str(), "tun" | "tuic-server")
            && raw.get().starts_with('{')
        {
            let entry = out.entry(key.clone()).or_insert(Value::Null);
            if entry.is_null() {
                *entry = Value::Object(Map::new());
            }
            if let Some(nested) = entry.as_object_mut() {
                return patch_fields(raw.get().as_bytes(), Some(&key), nested, lists);
            }
        }
        if parent.is_none() && key == "tun" && raw.get() == "null" {
            lists.0.clear();
        }
        let mut value = serde_json::from_str(raw.get())?;
        if parent == Some("tun") {
            lists.restore(&key, out.get(&key), &mut value);
        }
        if let Some(old) = out.insert(key.clone(), value) {
            let mut check = serde_json::json!({key: old});
            if let Some(name) = parent {
                check = serde_json::json!({name: check});
            }
            serde_json::from_value::<SettingsPatch>(check)?;
        }
        Ok(())
    })
}

pub(super) fn patch(body: &[u8]) -> serde_json::Result<SettingsPatch> {
    let mut values = Map::new();
    patch_fields(body, None, &mut values, &mut TunLists::default())?;
    serde_json::from_value(Value::Object(values))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_config_selects_the_default_file_only_for_reload() {
        assert_eq!(strings(b" null\n", ["payload", "path"]).unwrap(), ["", ""]);
        assert_eq!(member(b"null").unwrap(), "");
        assert!(patch(b"null").is_err());
        assert!(strings(b"[]", ["payload", "path"]).is_err());
    }

    #[test]
    fn only_struct_field_names_are_folded() {
        let mut entries = Map::new();
        patch_fields(
            br#"{"TUIC-Server":{"Enable":false, "Users":{"Alice":"Secret","alice":"other"}},"tuic-SERVER":{"LISTEN":"Local"}}"#,
            None,
            &mut entries,
            &mut TunLists::default(),
        )
        .unwrap();
        assert_eq!(
            entries["tuic-server"],
            serde_json::json!({"enable":false,"users":{"Alice":"Secret","alice":"other"},"listen":"Local"})
        );
    }

    #[test]
    fn a_later_value_does_not_hide_an_earlier_error() {
        for body in [
            r#"{"IPv6":1,"ipv6":false}"#,
            r#"{"tuic-server":{"ENABLE":"false","enable":false}}"#,
            r#"{"tcptun-config":{},"TCPTUN-CONFIG":"ignored"}"#,
            r#"{"tun":{"dns-hijack":[123],"DNS-HIJACK":[null]}}"#,
            r#"{"mode": "direct"} {}"#,
        ] {
            assert!(patch(body.as_bytes()).is_err());
        }
    }

    #[test]
    fn null_preserves_nested_values_in_the_same_update() {
        let mut entries = Map::new();
        patch_fields(
            br#"{"tun":{"enable":true,"dns-hijack":["any:53"]},"TUN":{"Enable":null,"DNS-HIJACK":[null,null]}}"#,
            None,
            &mut entries,
            &mut TunLists::default(),
        )
        .unwrap();
        assert_eq!(
            entries["tun"],
            serde_json::json!({"enable":true,"dns-hijack":["any:53",""]})
        );
        assert!(patch(br#"{"tun":{"enable":null},"tuic-server":{"ENABLE":null}}"#).is_ok());
    }

    #[test]
    fn short_lists_keep_only_the_unused_tail_until_cleared() {
        let mut entries = Map::new();
        patch_fields(
            br#"{"tun":{"include-uid":[1,2,3],"Include-UID":[4,5],"include-uid":[6]},
                "Tun":{"INCLUDE-UID":[null,null,null,null],
                       "dns-hijack":["x","y"],"dns-hijack":["z"],"dns-hijack":[],"dns-hijack":[null,null]}}"#,
            None,
            &mut entries,
            &mut TunLists::default(),
        )
        .unwrap();
        assert_eq!(
            entries["tun"]["include-uid"],
            serde_json::json!([6, 5, 3, 0])
        );
        assert_eq!(entries["tun"]["dns-hijack"], serde_json::json!(["", ""]));
    }

    #[test]
    fn string_fields_use_the_last_supplied_string() {
        let body = br#"{"Name":"first","NAME":"Second","name":null,"nameX":[]}"#;
        assert_eq!(strings(body, ["name"]).unwrap(), ["Second"]);
        assert!(strings(br#"{"Name":false,"name":"ok"}"#, ["name"]).is_err());
        assert!(strings(br#"["name"]"#, ["name"]).is_err());
    }

    #[test]
    fn numeric_rule_aliases_follow_the_request_order() {
        assert_eq!(
            rules(br#"{"01":true,"+1":false, "1":true, "0":null}"#).unwrap(),
            HashMap::from([(1, true), (0, false)])
        );
        assert!(rules(br#"{" 1":true}"#).is_err());
        assert!(rules(br#"{"1":false,"2":-1}"#).is_err());
    }
}
