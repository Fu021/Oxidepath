//! 控制器的 GET 不隐式支持 HEAD。固定版先查找资源，再决定是 404 还是 405。
//! 只在方法不匹配时执行额外检查。正常查询、测速和更新仍在各自的处理器中完成。

use std::sync::Arc;

use axum::{
    Extension,
    extract::Path,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{MethodRouter, any},
};

use super::{error, names};
use crate::{config::Config, runtime::Runtime};

type Routes = MethodRouter<Arc<Config>>;

#[derive(Clone, Copy)]
pub(super) enum Resource {
    Plain,
    Proxy,
    RuleSource,
    ProxySource,
    SourceMember,
    HealthCheck,
}

impl Resource {
    pub(super) fn methods(self, allow: &'static str, routes: Routes) -> Routes {
        let reject = move |Extension(runtime): Extension<Arc<Runtime>>,
                           uri: Uri,
                           Path(params): Path<Vec<String>>| async move {
            if !params.is_empty() {
                let snapshot = runtime.snapshot();
                let params = names::labels(uri.path(), params);
                if !self.exists(&snapshot.config, &params) {
                    return error(StatusCode::NOT_FOUND, "Resource not found");
                }
            }
            if allow.is_empty() {
                return not_found();
            }
            (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)]).into_response()
        };
        // any 关闭 axum 自动增加的 Allow，避免 404 也带上允许的方法。
        any(reject).head(reject).merge(routes)
    }

    /// 已查找到节点或成员，但子路径不接受尾斜杠。
    pub(super) fn missing_child(self) -> Routes {
        self.methods("", MethodRouter::new())
    }

    fn exists(self, config: &Config, params: &[String]) -> bool {
        let outbounds = &config.outbounds;
        match (self, params) {
            (Self::Proxy, [name]) => outbounds.contains(name),
            (Self::RuleSource, [name]) => config.rule_providers.contains_key(name),
            (Self::ProxySource, [name]) => outbounds.has_provider(name),
            (Self::SourceMember, [name, member]) => {
                outbounds.provider_member(name, member).is_some()
            }
            // healthcheck 只在 GET 时命中专门路由，其余方法按同名成员查找。
            (Self::HealthCheck, [name]) => outbounds.provider_member(name, "healthcheck").is_some(),
            _ => true,
        }
    }
}

pub(super) fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
        "404 page not found\n",
    )
        .into_response()
}
