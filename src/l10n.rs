//! 服务端动态文案本地化；默认跟随系统区域，非中文统一回退英文。
//! @author kongweiguang

/// 插件运行期语言。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Locale {
    ZhCn,
    En,
}

impl Locale {
    /// 检测系统默认语言；仅中文区域使用简体中文，其余统一使用英文。
    ///
    /// @author kongweiguang
    pub fn detect() -> Self {
        match sys_locale::get_locale() {
            Some(locale) if locale.to_ascii_lowercase().starts_with("zh") => Self::ZhCn,
            _ => Self::En,
        }
    }

    /// 返回双语文案。
    ///
    /// @author kongweiguang
    pub fn pick<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::ZhCn => zh,
            Self::En => en,
        }
    }
}
