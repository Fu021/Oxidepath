//! 只解释路由匹配完成后的节点、组和订阅名称。保持请求 URI 和 JSON 里的名称不变。

use axum::{
    extract::{FromRequestParts, Path, rejection::PathRejection},
    http::request::Parts,
};

use crate::go_url;

pub(super) struct Name(pub String);
pub(super) struct ProviderMember(pub String, pub String);

// Go 的 URL 仅在原始拼写偏离默认转义时保留 RawPath。路由器优先使用 RawPath，
// 否则使用已解码的 Path，控制器随后还会对捕获的参数做一次 PathUnescape。
// axum 已经解码一次。只有名称含 % 且完整路径使用了默认转义时才需要再处理。
fn canonical(path: &str) -> bool {
    path.contains("%25")
        && go_url::path_unescape(path).is_some_and(|value| go_url::escape_path(&value) == path)
}

fn label(value: String, decode: bool) -> String {
    if decode
        && value.contains('%')
        && let Some(name) = go_url::path_unescape(&value)
    {
        return name;
    }
    value
}

pub(super) fn labels(path: &str, values: Vec<String>) -> Vec<String> {
    let decode = canonical(path);
    values
        .into_iter()
        .map(|value| label(value, decode))
        .collect()
}

impl<S: Send + Sync> FromRequestParts<S> for Name {
    type Rejection = PathRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Path(name) = Path::<String>::from_request_parts(parts, state).await?;
        Ok(Name(label(name, canonical(parts.uri.path()))))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ProviderMember {
    type Rejection = PathRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Path((name, member)) =
            Path::<(String, String)>::from_request_parts(parts, state).await?;
        let decode = canonical(parts.uri.path());
        Ok(ProviderMember(label(name, decode), label(member, decode)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_path_applies_to_both_names() {
        assert!(canonical("/providers/proxies/g%2520A/m%2520B"));
        assert!(!canonical("/providers/proxies/g%2FA/m%2520B"));
        assert!(!canonical("/providers/proxies/g%2520A/m%2FB"));
        assert_eq!(label("m%20B".to_owned(), false), "m%20B");
        assert_eq!(label("m%20B".to_owned(), true), "m B");
    }

    #[test]
    fn escapes_are_used_once_and_invalid_spelling_is_preserved() {
        assert_eq!(label("q%2520p".to_owned(), true), "q%20p");
        assert_eq!(label("q+%2Bp".to_owned(), true), "q++p");
        assert_eq!(label("q%20p%".to_owned(), true), "q%20p%");
    }
}
