//! 控制器按配置顺序输出规则。每次只构造一项，避免缓冲整棵 JSON 树再复制一次。

use std::{borrow::Cow, time::SystemTime};

use serde::{Serialize, Serializer};

use super::{Rule, RuleTable};

#[derive(Serialize)]
struct Response<'a> {
    #[serde(serialize_with = "serialize_rules")]
    rules: &'a [Rule],
}

impl RuleTable {
    pub fn view(&self) -> impl Serialize + '_ {
        Response { rules: &self.0 }
    }
}

#[derive(Serialize)]
struct Item<'a> {
    extra: Extra,
    index: usize,
    payload: Cow<'a, str>,
    proxy: &'a str,
    size: i32,
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Extra {
    disabled: bool,
    hit_at: Cow<'static, str>,
    hit_count: u64,
    miss_at: Cow<'static, str>,
    miss_count: u64,
}

fn timestamp(value: Option<SystemTime>) -> Cow<'static, str> {
    match value {
        None => Cow::Borrowed("1970-01-01T00:00:00Z"),
        Some(time) => Cow::Owned(crate::go_time::rfc3339_nano(time)),
    }
}

fn serialize_rules<S: Serializer>(rules: &[Rule], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rules.iter().enumerate().map(|(index, rule)| {
        let (kind, payload) = rule.condition.description();
        // 一次取得同一条规则的完整计数，格式化和序列化时不占用转发路径的锁。
        let stats = *rule.stats.lock().unwrap();
        Item {
            extra: Extra {
                disabled: stats.disabled,
                hit_at: timestamp(stats.hit_at),
                hit_count: stats.hit_count,
                miss_at: timestamp(stats.miss_at),
                miss_count: stats.miss_count,
            },
            index,
            payload,
            proxy: &rule.policy,
            size: -1,
            kind,
        }
    }))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn timestamps_match_the_controller_format() {
        let epoch = SystemTime::UNIX_EPOCH;
        assert_eq!(timestamp(None), timestamp(Some(epoch)));
        assert_eq!(
            timestamp(Some(epoch + Duration::from_millis(100))),
            "1970-01-01T00:00:00.1Z"
        );
        assert_eq!(
            timestamp(Some(epoch + Duration::from_nanos(2_300))),
            "1970-01-01T00:00:00.0000023Z"
        );
    }
}
