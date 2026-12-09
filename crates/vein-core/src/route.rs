//! Pure route normalization and dev-server noise filtering.
//!
//! This module contains zero OS-specific APIs so `vein-core` stays portable
//! and unit-testable across all platforms.

/// Category of a dev-server noise request that should be counted but not stored in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoiseCategory {
    /// Hot Module Replacement endpoints (`/_next/webpack-hmr`, `@vite/client`, `/__vite_ping`).
    Hmr,
    /// Static asset file extensions (`.js`, `.css`, `.map`, `.png`, `.jpg`, `.svg`, `.woff2`, `.ico`).
    StaticAsset,
    /// Next.js static build output (`/_next/static/**`).
    NextStatic,
}

/// Configurable noise filter matching architecture v0.1 section 6 defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseFilter {
    pub filter_hmr: bool,
    pub filter_static_assets: bool,
    pub filter_next_static: bool,
}

impl Default for NoiseFilter {
    fn default() -> Self {
        Self {
            filter_hmr: true,
            filter_static_assets: true,
            filter_next_static: true,
        }
    }
}

impl From<&crate::config::NoiseConfig> for NoiseFilter {
    fn from(cfg: &crate::config::NoiseConfig) -> Self {
        Self {
            filter_hmr: cfg.hmr,
            filter_static_assets: cfg.static_assets,
            filter_next_static: cfg.next_static,
        }
    }
}

const STATIC_ASSET_EXTENSIONS: [&str; 8] = [
    ".js", ".css", ".map", ".png", ".jpg", ".svg", ".woff2", ".ico",
];

impl NoiseFilter {
    /// Classifies a request path against enabled noise-filter categories.
    ///
    /// Query strings (anything from `?` onward) are stripped before matching.
    #[must_use]
    pub fn classify(&self, raw_path: &str) -> Option<NoiseCategory> {
        let path = strip_query_and_fragment(raw_path);

        if self.filter_hmr && is_hmr_path(path) {
            return Some(NoiseCategory::Hmr);
        }

        if self.filter_next_static && is_next_static_path(path) {
            return Some(NoiseCategory::NextStatic);
        }

        if self.filter_static_assets && is_static_asset_path(path) {
            return Some(NoiseCategory::StaticAsset);
        }

        None
    }

    /// Returns `true` if the path should be counted as noise rather than stored in full.
    #[must_use]
    pub fn is_noise(&self, raw_path: &str) -> bool {
        self.classify(raw_path).is_some()
    }
}

/// Normalizes an HTTP path into a canonical route template.
///
/// Explicit patterns from `routes.normalize` in `vein.yml` take precedence over
/// automatic ID normalization. When no explicit rule matches, numeric segments,
/// UUIDs, and long hex/base64/high-entropy IDs are replaced with `:id`.
#[must_use]
pub fn normalize(path: &str, rules: &[String]) -> String {
    let clean = strip_query_and_fragment(path);
    let segments = split_path_segments(clean);

    for rule in rules {
        if let Some(matched) = match_rule(&segments, rule) {
            return matched;
        }
    }

    if segments.is_empty() {
        return "/".to_owned();
    }

    let mut out = String::with_capacity(clean.len().max(1));
    for seg in segments {
        out.push('/');
        if is_dynamic_id_segment(seg) {
            out.push_str(":id");
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// Formats a normalized route, tagging Next.js Server Actions (`Next-Action` header)
/// as `POST <page route> [action]`.
#[must_use]
pub fn normalize_request_route(
    method: &str,
    path: &str,
    rules: &[String],
    has_next_action_header: bool,
) -> String {
    let route = normalize(path, rules);
    if has_next_action_header && method.eq_ignore_ascii_case("POST") {
        format!("POST {route} [action]")
    } else {
        route
    }
}

fn strip_query_and_fragment(path: &str) -> &str {
    let without_query = path.split_once('?').map_or(path, |(p, _)| p);
    without_query
        .split_once('#')
        .map_or(without_query, |(p, _)| p)
}

fn split_path_segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

fn is_hmr_path(path: &str) -> bool {
    path == "/_next/webpack-hmr"
        || path.starts_with("/_next/webpack-hmr/")
        || path == "/__vite_ping"
        || path == "/@vite/client"
        || path == "@vite/client"
        || path.ends_with("/@vite/client")
}

fn is_next_static_path(path: &str) -> bool {
    path == "/_next/static" || path.starts_with("/_next/static/")
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    STATIC_ASSET_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Matches path segments against a `routes.normalize` pattern.
///
/// Supported pattern tokens:
/// - Literal segment (exact match)
/// - `:name` (matches any single non-empty segment)
/// - `*` (matches any single non-empty segment)
/// - `**` (matches zero or more trailing or intermediate segments)
fn match_rule(path_segments: &[&str], rule: &str) -> Option<String> {
    let clean_rule = strip_query_and_fragment(rule.trim());
    if clean_rule.is_empty() {
        return None;
    }

    let rule_segments = split_path_segments(clean_rule);
    if rule_segments.is_empty() {
        return if path_segments.is_empty() {
            Some("/".to_owned())
        } else {
            None
        };
    }

    if !segments_match(&rule_segments, path_segments) {
        return None;
    }

    let mut canonical = String::with_capacity(clean_rule.len() + 1);
    for seg in rule_segments {
        canonical.push('/');
        canonical.push_str(seg);
    }
    Some(canonical)
}

fn segments_match(pattern: &[&str], input: &[&str]) -> bool {
    let Some((&first_pat, rest_pat)) = pattern.split_first() else {
        return input.is_empty();
    };

    if first_pat == "**" {
        if rest_pat.is_empty() {
            return true;
        }
        for split_idx in 0..=input.len() {
            if segments_match(rest_pat, &input[split_idx..]) {
                return true;
            }
        }
        return false;
    }

    let Some((&first_in, rest_in)) = input.split_first() else {
        return false;
    };

    let single_matches = first_pat == "*"
        || (first_pat.starts_with(':') && first_pat.len() > 1)
        || first_pat == first_in;
    if !single_matches {
        return false;
    }

    segments_match(rest_pat, rest_in)
}

fn is_dynamic_id_segment(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }

    if is_numeric_id(segment) || is_uuid(segment) || is_long_hex_id(segment) {
        return true;
    }

    is_long_base64_or_opaque_id(segment)
}

fn is_numeric_id(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
}

/// Canonical 36-byte UUID (`8-4-4-4-12` hex digits separated by `-`).
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &byte) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Long hexadecimal ID (e.g. Mongo ObjectId, SHA/MD5 digests, compact UUIDs).
fn is_long_hex_id(s: &str) -> bool {
    let len = s.len();
    if len < 12 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    len >= 16 || s.bytes().any(|b| b.is_ascii_digit())
}

/// Long base64, base64url, ULID, CUID, or NanoID style opaque identifier.
///
/// Avoids false positives on human-readable kebab-case / snake_case / camelCase
/// route names (e.g. `user-settings-preferences`, `v2-migration-guide`).
fn is_long_base64_or_opaque_id(s: &str) -> bool {
    let len = s.len();
    if len < 16 {
        return false;
    }

    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'='))
    {
        return false;
    }

    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_base64_padding = s.ends_with('=');
    let has_plus = s.bytes().any(|b| b == b'+');
    let separator_count = s.bytes().filter(|&b| b == b'-' || b == b'_').count();

    // Standard base64 tokens with padding or '+' characters (e.g. `dGhpcyBpcyBhIGJhc2U2NCBpZA==`).
    if has_base64_padding || has_plus {
        return has_upper || has_lower || has_digit;
    }

    // No separators: ULID (26 chars), CUID (25 chars), base64url without -/_.
    if separator_count == 0 {
        return has_digit;
    }

    // Prefixed opaque IDs like `ord_1234567890abcdef` or `cus_NffrFeUfNV2Hib`.
    if separator_count == 1
        && let Some((prefix, suffix)) = s.split_once('_')
        && (2..=6).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_alphabetic())
        && suffix.len() >= 12
        && (suffix.bytes().any(|b| b.is_ascii_digit())
            || (suffix.bytes().any(|b| b.is_ascii_uppercase())
                && suffix.bytes().any(|b| b.is_ascii_lowercase())))
    {
        return true;
    }

    // Base64url / NanoID tokens containing `-` or `_`: require length >= 20 and mixed
    // digits + uppercase + lowercase to distinguish from kebab-case English slugs.
    len >= 20 && has_digit && has_upper && has_lower
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_numeric_uuid_hex_and_base64_segments() {
        assert_eq!(normalize("/", &[]), "/");
        assert_eq!(normalize("/api/orders/12345", &[]), "/api/orders/:id");
        assert_eq!(
            normalize("/api/orders/12345/items/67890?expand=true", &[]),
            "/api/orders/:id/items/:id"
        );
        assert_eq!(
            normalize(
                "/api/users/550e8400-e29b-41d4-a716-446655440000/profile",
                &[]
            ),
            "/api/users/:id/profile"
        );
        assert_eq!(
            normalize("/api/docs/65a1f2b3c4d5e6f7a8b9c0d1", &[]),
            "/api/docs/:id"
        );
        assert_eq!(
            normalize("/api/tokens/dGhpcyBpcyBhIGJhc2U2NCBpZA==", &[]),
            "/api/tokens/:id"
        );
        assert_eq!(
            normalize("/api/items/01ARZ3NDEKTSV4RRFFQ69G5FAV", &[]),
            "/api/items/:id"
        );
        assert_eq!(
            normalize("/api/items/V1StGXR8_Z5jdHi6B-myT", &[]),
            "/api/items/:id"
        );
        assert_eq!(
            normalize("/api/items/cjld2cjxh0000qzrmn831i7rn", &[]),
            "/api/items/:id"
        );
        assert_eq!(
            normalize("/api/orders/ord_1234567890abcdef", &[]),
            "/api/orders/:id"
        );
    }

    #[test]
    fn preserves_normal_route_segments_without_false_positives() {
        assert_eq!(normalize("/api/v1/orders", &[]), "/api/v1/orders");
        assert_eq!(
            normalize("/api/user-settings-preferences", &[]),
            "/api/user-settings-preferences"
        );
        assert_eq!(
            normalize("/api/v2-migration-guide", &[]),
            "/api/v2-migration-guide"
        );
        assert_eq!(
            normalize("/api/export_csv_report", &[]),
            "/api/export_csv_report"
        );
        assert_eq!(
            normalize("/api/myLongCamelCaseRoute", &[]),
            "/api/myLongCamelCaseRoute"
        );
    }

    #[test]
    fn explicit_config_rules_take_precedence() {
        let rules = vec![
            "/api/orders/:order_slug".to_owned(),
            "/api/portal/**".to_owned(),
            "/api/files/*/download".to_owned(),
        ];

        assert_eq!(
            normalize("/api/orders/acme-corp-order", &rules),
            "/api/orders/:order_slug"
        );
        assert_eq!(
            normalize("/api/orders/99999", &rules),
            "/api/orders/:order_slug"
        );
        assert_eq!(
            normalize("/api/portal/customers/42/invoices", &rules),
            "/api/portal/**"
        );
        assert_eq!(
            normalize("/api/files/report-q4/download", &rules),
            "/api/files/*/download"
        );
        // Non-matching path falls back to automatic normalization.
        assert_eq!(normalize("/api/invoices/42", &rules), "/api/invoices/:id");
    }

    #[test]
    fn formats_nextjs_server_actions() {
        let rules = vec!["/orders/:id".to_owned()];
        assert_eq!(
            normalize_request_route("POST", "/orders/42", &rules, true),
            "POST /orders/:id [action]"
        );
        assert_eq!(
            normalize_request_route("POST", "/dashboard", &[], true),
            "POST /dashboard [action]"
        );
        // Non-POST or missing header keeps plain normalized route.
        assert_eq!(
            normalize_request_route("GET", "/orders/42", &rules, true),
            "/orders/:id"
        );
        assert_eq!(
            normalize_request_route("POST", "/orders/42", &rules, false),
            "/orders/:id"
        );
    }

    #[test]
    fn noise_filter_matches_architecture_defaults_and_respects_toggles() {
        let filter = NoiseFilter::default();

        // HMR
        assert_eq!(
            filter.classify("/_next/webpack-hmr"),
            Some(NoiseCategory::Hmr)
        );
        assert_eq!(filter.classify("/@vite/client"), Some(NoiseCategory::Hmr));
        assert_eq!(filter.classify("/__vite_ping"), Some(NoiseCategory::Hmr));

        // Next static
        assert_eq!(
            filter.classify("/_next/static/chunks/main-123.js"),
            Some(NoiseCategory::NextStatic)
        );
        assert_eq!(
            filter.classify("/_next/static/media/font.ttf"),
            Some(NoiseCategory::NextStatic)
        );

        // Static assets (including query strings and uppercase extensions)
        for path in [
            "/assets/app.js?v=123",
            "/styles/main.css",
            "/assets/app.js.map",
            "/img/logo.PNG",
            "/img/hero.jpg",
            "/icons/check.svg",
            "/fonts/inter.woff2",
            "/favicon.ico",
        ] {
            assert_eq!(
                filter.classify(path),
                Some(NoiseCategory::StaticAsset),
                "expected static asset noise for {path}"
            );
        }

        // Application routes are NOT noise
        for path in [
            "/",
            "/api/orders",
            "/api/orders/123",
            "/api/health",
            "/events",
            "/ws/chat",
        ] {
            assert!(!filter.is_noise(path), "unexpected noise match for {path}");
        }

        // Toggles disable individual categories
        let no_static = NoiseFilter {
            filter_hmr: true,
            filter_static_assets: false,
            filter_next_static: true,
        };
        assert!(!no_static.is_noise("/assets/app.js"));
        assert!(no_static.is_noise("/_next/static/chunks/main.js"));
        assert!(no_static.is_noise("/__vite_ping"));
    }
}
