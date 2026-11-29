//! The architecture tests. They read the source files with `syn` and fail when
//! the boundaries of the design are crossed:
//!
//! * the vault modules (`src/vault/**`) never name the application state, the
//!   kit's core state, its cookie key or its crypto, nor the server's secrets,
//!   and take their state only through `FromRef` (a deny-list of names, not an
//!   allow-list of crates);
//! * the sharing modules (`src/sharing/**`, delivery 2) are held to the same
//!   rules as the vault modules, by the same scan;
//! * the vault and sharing routes are generic over the state and never apply
//!   one;
//! * the types that carry ciphertext, tags, messages or proofs have no derived
//!   `Debug`, so a stray `{:?}` cannot print them.
//!
//! Doc comments are prose and are not scanned.
//!
//! The vault modules also may not reach code that this scan cannot see:
//! `#[path]`, `include!`, `include_str!`, `include_bytes!`, `extern crate`, glob
//! imports from `vole_kit`, `crate`, `crate::auth` and `crate::http`, and
//! relative paths that climb (`super::super::state`) are all refused.
//! `SessionAuth` is the handle that holds the cookie key. Its name may appear
//! in one place only: the bound `SessionAuth: FromRef<S>` that a route needs to
//! take a session extractor (and in the `use` that names it). Taking it as state
//! or calling anything on it is refused. Of `crate::http::extract` the vault
//! modules may name only the extractors `VaultSession`, `ScopedSession`,
//! `FreshReauth` and `SignedBody`, and the markers in `caps`. Everything else
//! there is refused: `Cap` (a vault module must not invent a capability),
//! `ProvenBody` (it must not stand in for a permit of the library),
//! `session_binding`, `SessionClock`, `AdminSession` and the header names.
//! `VaultCaller`, the extractor of a route that takes a session cookie or a
//! device token, is allowed too; what it holds inside (`Credential`) is not.
//!
//! The vault modules never handle a device token themselves: they may not
//! name the token tables (`ferret_devices`, `ferret_access`, `ferret_refresh`)
//! in a string, nor the types and calls that issue, look up or check a token
//! (`DeviceAuth`, `TokenSecret`, `issue_access`, ...), nor reach into the
//! modules of tokens by any path (`crate::auth::{dpop, tokens, refresh,
//! devices, device_login}`, or `crate::auth` without an item).
//!
//! The proof of a signed request is checked only through the handle
//! `crate::state::Proofs`, which `auth::proofs` builds. The vault modules may
//! not name the OPAQUE library's context, its proof checks, its sign-in and
//! registration calls, or its store of nonces, and may not build by hand one
//! of the library's permits or requests, a `SignedBody`, a `FreshReauth` or a
//! `Proofs`: no struct literal (also inside a macro), no `impl` for one of
//! them, no type alias of one and no `use` that renames one.
//!
//! What a syntactic deny-list cannot see, and this one does not claim to:
//! strings built at compile time (`concat!`), macros defined outside `vault/`,
//! type aliases defined outside `vault/`, and a type that wraps bytes in a
//! foreign type or a `String`. A `macro_rules!` in `vault/` is refused, so a
//! name cannot be put together there from a macro's arguments. Raw identifiers
//! (`r#Name`) are read as the name they stand for.

use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{GenericArgument, PathArguments, ReturnType, Type, UseTree, WherePredicate};

/// Identifiers the vault modules must not use.
const FORBIDDEN_IDENTS: &[&str] = &[
    "FerretState",
    "Core",
    "session_key",
    "Key",
    "SignedCookieJar",
    "PrivateCookieJar",
    "aws_lc_rs",
    "Secrets",
    "ServerKeys",
    "StateSealKey",
    "SessionAuth",
    // The items of `http::extract` that only the extractors and the handle
    // use: a capability marker, the permit trait and the session binding.
    "Cap",
    "ProvenBody",
    "session_binding",
    // The OPAQUE library's context, proof checks, sign-in, registration and
    // store of nonces: a vault module checks a proof through `Proofs` only.
    "AuthContext",
    "authorize_signed",
    "authorize_replacement",
    "issue_challenge",
    "ChallengeStore",
    "InMemoryChallengeStore",
    "ChallengeKey",
    "login_start",
    "login_finish",
    "register_start",
    "register_finish",
    "verify_auth_proof",
    "verify_recovery_proof",
    // The machinery of device tokens: a vault module takes a caller from its
    // extractor and never issues, looks up or checks a token itself.
    "DeviceAuth",
    "JtiCache",
    "RefreshGrace",
    "TokenSecret",
    "IssuedTokens",
    "issue_access",
    "issue_for_new_device",
    "lookup_access",
];

/// The only items of `crate::state` that the vault modules may name: the narrow
/// handles. The database, the proof checks of signed requests, the import
/// windows and the backup status; none of them hands out a key of the server.
const NARROW_STATE: &[&str] = &["VaultDb", "Proofs", "ImportWindows", "BackupStatus"];

/// The only items of `crate::http::extract` that the vault modules may name:
/// the extractors of a route and the capability markers (`caps::*`).
const EXTRACT_ALLOWED: &[&str] = &[
    "VaultSession",
    "ScopedSession",
    "FreshReauth",
    "SignedBody",
    "caps",
    // The caller of a route that takes a session cookie or a device token.
    "VaultCaller",
    // A tighter cap on the body of one signed route: it can only lower what
    // `SignedBody` reads.
    "SignedBodyLimit",
];

/// Types that only the library, the extractors or `auth::proofs` may build. A
/// vault module that wrote one by hand could forge a permit, a proof request,
/// a fresh re-authentication or the handle itself.
const BUILT_ELSEWHERE: &[&str] = &[
    "SignedPermit",
    "ReplacePermit",
    "WriteBasis",
    "SignedRequest",
    "ReplaceRequest",
    "SignedBody",
    "FreshReauth",
    "Proofs",
];

/// Macros that pull in a file the scan does not read.
const INCLUDE_MACROS: &[&str] = &["include", "include_str", "include_bytes"];

/// The modules of device tokens: a vault module names none of them, by any
/// path.
const TOKEN_MODULES: &[&str] = &["dpop", "tokens", "refresh", "devices", "device_login"];

/// Text the vault modules must not have in a string.
const FORBIDDEN_LITERALS: &[&str] = &[
    "session.key",
    "session_key",
    // The tables of device tokens.
    "ferret_devices",
    "ferret_access",
    "ferret_refresh",
];

/// Types with a byte field that are not secret and may derive `Debug`: a device
/// id, and the hashes that key a session row and a token row.
const DERIVED_DEBUG_ALLOWED: &[&str] = &["DeviceId", "SidHash", "TokenHash"];

/// Types that must not derive `Debug` besides those the wire module lists in
/// `redacted_debug!`.
const ALSO_REDACTED: &[&str] = &["SessionSecret", "Secrets", "TokenSecret"];

/// The name an identifier stands for: `r#Name` is `Name`.
fn ident_name(ident: &syn::Ident) -> String {
    let text = ident.to_string();
    match text.strip_prefix("r#") {
        Some(rest) => rest.to_string(),
        None => text,
    }
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `.rs` file under `dir`, sorted.
fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let entries = std::fs::read_dir(&next).unwrap_or_else(|e| panic!("{next:?}: {e}"));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn parse(path: &Path) -> Result<syn::File, String> {
    let source = std::fs::read_to_string(path).map_err(|e| format!("{path:?}: {e}"))?;
    syn::parse_file(&source).map_err(|e| format!("{path:?}: does not parse: {e}"))
}

// ---------------------------------------------------------------------------
// The deny-list
// ---------------------------------------------------------------------------

struct Names {
    file: String,
    found: Vec<String>,
    /// Inside a `type` alias: every path there is looked at for the types of
    /// [`BUILT_ELSEWHERE`].
    in_alias: bool,
}

impl Names {
    fn hit(&mut self, what: String) {
        self.found.push(format!("{}: {what}", self.file));
    }

    /// A path of an expression, a type or a pattern, as segments:
    /// `crate::state::VaultDb` is `["crate", "state", "VaultDb"]`. A path that
    /// starts with `super` is checked as if it started at the crate root, since
    /// it may climb out of `vault/`.
    fn check_path(&mut self, segments: &[String]) {
        let supers = segments.iter().take_while(|s| *s == "super").count();
        if supers > 0 {
            let mut rooted = vec!["crate".to_string()];
            rooted.extend_from_slice(&segments[supers..]);
            self.check_rooted(&rooted, &segments.join("::"));
        } else {
            self.check_rooted(segments, &segments.join("::"));
        }
    }

    fn check_rooted(&mut self, segments: &[String], joined: &str) {
        let at = |i: usize| segments.get(i).map(String::as_str);
        match (at(0), at(1)) {
            (Some("vole_kit"), Some("crypto" | "state")) => {
                self.hit(format!("names `{joined}`"));
            }
            (Some("crate"), Some("state")) if !at(2).is_some_and(|n| NARROW_STATE.contains(&n)) => {
                self.hit(format!(
                    "names `{joined}` (only the narrow handles {NARROW_STATE:?} of `crate::state` are allowed)"
                ));
            }
            (Some("crate"), Some("auth")) if matches!(at(2), Some("secrets" | "proofs")) => {
                self.hit(format!(
                    "names `{joined}` (the proof checks come as `crate::state::Proofs`)"
                ));
            }
            (Some("crate"), Some("auth")) if at(2).is_some_and(|n| TOKEN_MODULES.contains(&n)) => {
                self.hit(format!(
                    "names `{joined}` (device tokens are checked by the extractor, never in `vault/`)"
                ));
            }
            (Some("crate"), Some("auth")) if at(2).is_none() => {
                self.hit(format!(
                    "names `{joined}` without an item (a later `auth::..` would not be rooted)"
                ));
            }
            (Some("crate"), Some("http")) if at(2).is_none() => {
                self.hit(format!(
                    "names `{joined}` without an item (a later `http::extract::..` would not be rooted)"
                ));
            }
            (Some("crate"), Some("http"))
                if at(2) == Some("extract")
                    && !at(3).is_some_and(|n| EXTRACT_ALLOWED.contains(&n)) =>
            {
                self.hit(format!(
                    "names `{joined}` (only {EXTRACT_ALLOWED:?} of `crate::http::extract` are allowed)"
                ));
            }
            _ => {}
        }
    }

    /// A path of a `use`. `alias` is the name after `as`.
    fn check_use_path(&mut self, segments: &[String], alias: Option<&str>) {
        let joined = segments.join("::");
        let last = segments.last().map(String::as_str);
        let is_glob = last == Some("*");
        let root = segments.first().map(String::as_str);
        let second = segments.get(1).map(String::as_str);
        let is_root_alone = matches!(root, Some("crate" | "vole_kit")) && segments.len() == 1;
        if let Some(alias) = alias {
            if FORBIDDEN_IDENTS.contains(&alias) {
                self.hit(format!("names `{alias}` (as an alias)"));
            }
            if is_root_alone {
                self.hit(format!(
                    "`use {joined} as {alias}` gives the root a name of its own"
                ));
            }
            if last == Some("SessionAuth") {
                self.hit("renames `SessionAuth`".to_string());
            }
            if let Some(name) = last.filter(|n| BUILT_ELSEWHERE.contains(n)) {
                self.hit(format!("renames `{name}`"));
            }
        } else if is_root_alone {
            self.hit(format!("`use {joined}` gives the root a name of its own"));
        }
        if is_glob
            && (root == Some("vole_kit")
                || (root == Some("crate")
                    && (segments.len() == 2 || matches!(second, Some("auth" | "http")))))
        {
            self.hit(format!("glob import `{joined}`"));
        }
        self.check_path(segments);
    }

    /// Looks through text that is not parsed (macro arguments, attribute lists).
    fn check_text(&mut self, text: &str) {
        for word in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            if FORBIDDEN_IDENTS.contains(&word) {
                self.hit(format!("names `{word}` (in a macro or attribute)"));
            }
        }
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        for path in [
            "vole_kit::crypto",
            "vole_kit::state",
            "crate::auth::secrets",
            "crate::auth::proofs",
            "crate::auth::dpop",
            "crate::auth::tokens",
            "crate::auth::refresh",
            "crate::auth::devices",
            "crate::auth::device_login",
            "super::state",
            "super::auth::secrets",
            "super::auth::proofs",
            "super::auth::dpop",
            "super::auth::tokens",
            "super::auth::refresh",
            "super::auth::devices",
            "super::auth::device_login",
            "super::http::extract",
        ] {
            if compact.contains(path) {
                self.hit(format!("names `{path}` (in a macro or attribute)"));
            }
        }
        let state_handles: Vec<String> = NARROW_STATE.iter().map(|n| format!("::{n}")).collect();
        let mut allowed_after: Vec<(&str, Vec<&str>)> = vec![(
            "crate::state",
            state_handles.iter().map(String::as_str).collect(),
        )];
        let extract_items: Vec<String> = EXTRACT_ALLOWED.iter().map(|n| format!("::{n}")).collect();
        allowed_after.push((
            "crate::http::extract",
            extract_items.iter().map(String::as_str).collect(),
        ));
        for (path, allowed) in &allowed_after {
            let mut rest = compact.as_str();
            while let Some(at) = rest.find(path) {
                rest = &rest[at + path.len()..];
                if !allowed.iter().any(|a| {
                    rest.strip_prefix(a).is_some_and(|after| {
                        !after.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    })
                }) {
                    self.hit(format!(
                        "names `{path}` other than {} (in a macro)",
                        allowed
                            .iter()
                            .map(|a| format!("`{}`", a.trim_start_matches(':')))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
        for literal in FORBIDDEN_LITERALS {
            if text.contains(literal) {
                self.hit(format!(
                    "has the text `{literal}` (in a macro or attribute)"
                ));
            }
        }
        // A struct literal of a type that is built elsewhere: `Name{` that is
        // not the end of a longer name.
        for name in BUILT_ELSEWHERE {
            let literal = format!("{name}{{");
            let mut from = 0;
            while let Some(at) = compact[from..].find(&literal) {
                let start = from + at;
                let longer = compact[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_');
                if !longer {
                    self.hit(format!("builds a `{name}` by hand (in a macro)"));
                    break;
                }
                from = start + literal.len();
            }
        }
    }
}

/// A `use` path with the name after `as`, if there is one.
struct UsePath {
    segments: Vec<String>,
    alias: Option<String>,
}

fn flatten(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<UsePath>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(ident_name(&p.ident));
            flatten(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let mut segments = prefix.clone();
            if n.ident != "self" {
                segments.push(ident_name(&n.ident));
            }
            out.push(UsePath {
                segments,
                alias: None,
            });
        }
        UseTree::Rename(r) => {
            let mut segments = prefix.clone();
            if r.ident != "self" {
                segments.push(ident_name(&r.ident));
            }
            out.push(UsePath {
                segments,
                alias: Some(ident_name(&r.rename)),
            });
        }
        UseTree::Glob(_) => {
            let mut segments = prefix.clone();
            segments.push("*".to_string());
            out.push(UsePath {
                segments,
                alias: None,
            });
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten(item, prefix, out);
            }
        }
    }
}

/// The one `use` of the cookie-key handle that is allowed: it names the type
/// that the `FromRef` bound of a route needs.
fn is_session_auth_import(path: &UsePath) -> bool {
    path.alias.is_none() && path.segments == ["crate", "http", "extract", "SessionAuth"]
}

/// `SessionAuth: FromRef<..>` (and nothing else about `SessionAuth`).
fn is_session_auth_from_ref(predicate: &WherePredicate) -> bool {
    let WherePredicate::Type(predicate) = predicate else {
        return false;
    };
    let Type::Path(bounded) = &predicate.bounded_ty else {
        return false;
    };
    let names: Vec<String> = bounded
        .path
        .segments
        .iter()
        .map(|s| ident_name(&s.ident))
        .collect();
    let session_auth =
        names == ["SessionAuth"] || names == ["crate", "http", "extract", "SessionAuth"];
    session_auth
        && bounded.qself.is_none()
        && !predicate.bounds.is_empty()
        && predicate.bounds.iter().all(|bound| {
            matches!(bound, syn::TypeParamBound::Trait(t)
                if t.path.segments.last().is_some_and(|s| s.ident == "FromRef"))
        })
}

impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let name = ident_name(ident);
        if FORBIDDEN_IDENTS.contains(&name.as_str()) {
            self.hit(format!("names `{name}`"));
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path.segments.iter().map(|s| ident_name(&s.ident)).collect();
        self.check_path(&segments);
        if self.in_alias
            && let Some(name) = segments
                .last()
                .filter(|n| BUILT_ELSEWHERE.contains(&n.as_str()))
        {
            self.hit(format!("gives `{name}` another name with a type alias"));
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_struct(&mut self, expr: &'ast syn::ExprStruct) {
        if let Some(last) = expr.path.segments.last() {
            let name = ident_name(&last.ident);
            if BUILT_ELSEWHERE.contains(&name.as_str()) {
                self.hit(format!("builds a `{name}` by hand"));
            }
        }
        visit::visit_expr_struct(self, expr);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        // An `impl` for one of them could build it with `Self { .. }`.
        if let Type::Path(ty) = &*item.self_ty
            && let Some(last) = ty.path.segments.last()
        {
            let name = ident_name(&last.ident);
            if BUILT_ELSEWHERE.contains(&name.as_str()) {
                self.hit(format!("implements something for `{name}`"));
            }
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        let outer = self.in_alias;
        self.in_alias = true;
        visit::visit_item_type(self, item);
        self.in_alias = outer;
    }

    fn visit_impl_item_type(&mut self, item: &'ast syn::ImplItemType) {
        let outer = self.in_alias;
        self.in_alias = true;
        visit::visit_impl_item_type(self, item);
        self.in_alias = outer;
    }

    fn visit_trait_item_type(&mut self, item: &'ast syn::TraitItemType) {
        let outer = self.in_alias;
        self.in_alias = true;
        visit::visit_trait_item_type(self, item);
        self.in_alias = outer;
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| ident_name(&s.ident) == "macro_rules")
        {
            self.hit("`macro_rules!` may put a name together that the scan cannot see".to_string());
        }
        visit::visit_item_macro(self, item);
    }

    fn visit_where_predicate(&mut self, predicate: &'ast WherePredicate) {
        if is_session_auth_from_ref(predicate)
            && let WherePredicate::Type(predicate) = predicate
        {
            // The bound is how a route says it can take a `VaultSession`; only
            // the trait it asks for is looked at.
            for bound in &predicate.bounds {
                self.visit_type_param_bound(bound);
            }
            return;
        }
        visit::visit_where_predicate(self, predicate);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut paths = Vec::new();
        flatten(&item.tree, &mut Vec::new(), &mut paths);
        for path in &paths {
            if is_session_auth_import(path) {
                continue;
            }
            for segment in &path.segments {
                if FORBIDDEN_IDENTS.contains(&segment.as_str()) {
                    self.hit(format!("names `{segment}`"));
                }
            }
            self.check_use_path(&path.segments, path.alias.as_deref());
        }
        // The idents of the tree were looked at above.
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        self.hit(format!("`extern crate {}` is not allowed", item.ident));
    }

    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        let value = lit.value();
        for literal in FORBIDDEN_LITERALS {
            if value.contains(literal) {
                self.hit(format!("has the string `{literal}`"));
            }
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if let Some(last) = mac.path.segments.last()
            && INCLUDE_MACROS.contains(&ident_name(&last.ident).as_str())
        {
            self.hit(format!(
                "`{}!` pulls in a file the scan does not read",
                last.ident
            ));
        }
        self.check_text(&mac.tokens.to_string());
        visit::visit_macro(self, mac);
    }

    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if attr.path().is_ident("path") {
            self.hit("`#[path]` pulls in a file the scan does not read".to_string());
        }
        // Doc comments are prose; a doc attribute that is not a string (an
        // `include_str!`) is looked at like any other expression.
        let is_prose = attr.path().is_ident("doc")
            && matches!(
                &attr.meta,
                syn::Meta::NameValue(nv) if matches!(nv.value, syn::Expr::Lit(_))
            );
        if is_prose {
            return;
        }
        if let syn::Meta::List(list) = &attr.meta {
            let text = list.tokens.to_string();
            let has_path = text
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == "path");
            if attr.path().is_ident("cfg_attr") && has_path {
                self.hit(
                    "`#[cfg_attr(.., path = ..)]` pulls in a file the scan does not read"
                        .to_string(),
                );
            }
            self.check_text(&text);
        }
        visit::visit_attribute(self, attr);
    }
}

/// The violations in one source text.
fn scan_names(file: &str, source: &str) -> Vec<String> {
    match syn::parse_file(source) {
        Ok(syntax) => {
            let mut names = Names {
                file: file.to_string(),
                found: Vec::new(),
                in_alias: false,
            };
            names.visit_file(&syntax);
            names.found
        }
        Err(e) => vec![format!("{file}: does not parse: {e}")],
    }
}

fn scan_dir_names(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for path in rust_files(dir) {
        let source = std::fs::read_to_string(&path).expect("a source file");
        found.extend(scan_names(&path.display().to_string(), &source));
    }
    found
}

#[test]
fn vault_modules_do_not_name_forbidden_identifiers() {
    let dir = manifest_dir().join("src/vault");
    assert!(
        rust_files(&dir).len() >= 10,
        "the vault modules are where the test expects them"
    );
    let found = scan_dir_names(&dir);
    assert!(
        found.is_empty(),
        "the vault modules cross the boundary:\n{}",
        found.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Generic routes
// ---------------------------------------------------------------------------

struct Shapes {
    file: String,
    found: Vec<String>,
    checked: usize,
}

impl Shapes {
    fn check_signature(&mut self, sig: &syn::Signature) {
        let ReturnType::Type(_, ty) = &sig.output else {
            return;
        };
        let Type::Path(path) = &**ty else {
            return;
        };
        let Some(last) = path.path.segments.last() else {
            return;
        };
        if last.ident != "Router" {
            return;
        }
        self.checked += 1;
        let params: Vec<String> = sig
            .generics
            .type_params()
            .map(|p| p.ident.to_string())
            .collect();
        let state = match &last.arguments {
            PathArguments::AngleBracketed(args) => args.args.first().and_then(|a| match a {
                GenericArgument::Type(Type::Path(p)) if p.path.segments.len() == 1 => {
                    p.path.segments.first().map(|s| s.ident.to_string())
                }
                _ => None,
            }),
            _ => None,
        };
        if !state.is_some_and(|s| params.contains(&s)) {
            self.found.push(format!(
                "{}: `{}` returns a Router that is not generic over its own state parameter",
                self.file, sig.ident
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Shapes {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.check_signature(&item.sig);
        visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.check_signature(&item.sig);
        visit::visit_impl_item_fn(self, item);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "with_state" {
            self.found.push(format!(
                "{}: applies a state with `with_state`; only the server's routers do",
                self.file
            ));
        }
        visit::visit_expr_method_call(self, call);
    }
}

fn scan_shapes(file: &str, source: &str) -> (Vec<String>, usize) {
    match syn::parse_file(source) {
        Ok(syntax) => {
            let mut shapes = Shapes {
                file: file.to_string(),
                found: Vec::new(),
                checked: 0,
            };
            shapes.visit_file(&syntax);
            (shapes.found, shapes.checked)
        }
        Err(e) => (vec![format!("{file}: does not parse: {e}")], 0),
    }
}

#[test]
fn vault_routes_are_generic_over_the_state_and_use_from_ref() {
    let mut found = Vec::new();
    let mut checked = 0;
    for path in rust_files(&manifest_dir().join("src/vault")) {
        let source = std::fs::read_to_string(&path).expect("a source file");
        let (hits, count) = scan_shapes(&path.display().to_string(), &source);
        found.extend(hits);
        checked += count;
    }
    assert!(
        found.is_empty(),
        "vault routes must be `fn routes<S>() -> Router<S>`:\n{}",
        found.join("\n")
    );
    assert!(checked >= 4, "the route functions were found ({checked})");

    // The narrow state comes through `FromRef`, and the session extractors ask
    // for nothing but the narrow `SessionAuth`.
    let state = std::fs::read_to_string(manifest_dir().join("src/state.rs")).expect("state.rs");
    assert!(state.contains("impl FromRef<FerretState> for VaultDb"));
    assert!(state.contains("impl FromRef<FerretState> for SessionAuth"));
    let extract =
        std::fs::read_to_string(manifest_dir().join("src/http/extract.rs")).expect("extract.rs");
    assert!(
        extract.matches("SessionAuth: FromRef<S>").count() >= 2,
        "both extractors are generic over the state"
    );
}

// ---------------------------------------------------------------------------
// No derived Debug on types that carry secrets or ciphertext
// ---------------------------------------------------------------------------

struct Declared {
    name: String,
    derives_debug: bool,
    holds_bytes: bool,
    file: String,
}

struct Types {
    file: String,
    declared: Vec<Declared>,
    redacted: Vec<String>,
}

fn derives_debug(attrs: &[syn::Attribute]) -> bool {
    let mut debug = false;
    for attr in attrs {
        if attr.path().is_ident("derive") {
            let _ = attr.parse_nested_meta(|meta| {
                if meta
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "Debug")
                {
                    debug = true;
                }
                Ok(())
            });
        } else if attr.path().is_ident("cfg_attr")
            && let syn::Meta::List(list) = &attr.meta
        {
            // `#[cfg_attr(feature, derive(.., Debug))]`
            let text = list.tokens.to_string();
            let words: Vec<&str> = text
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .collect();
            if words.contains(&"derive") && words.contains(&"Debug") {
                debug = true;
            }
        }
    }
    debug
}

/// Whether the type is, or contains, `u8` bytes in a `Vec`, a boxed slice or an
/// array.
fn holds_bytes(ty: &Type) -> bool {
    let is_u8 = |t: &Type| matches!(t, Type::Path(p) if p.path.is_ident("u8"));
    match ty {
        Type::Array(a) => is_u8(&a.elem) || holds_bytes(&a.elem),
        Type::Slice(s) => is_u8(&s.elem) || holds_bytes(&s.elem),
        Type::Reference(r) => holds_bytes(&r.elem),
        Type::Tuple(t) => t.elems.iter().any(holds_bytes),
        Type::Path(p) => p.path.segments.iter().any(|segment| {
            let PathArguments::AngleBracketed(args) = &segment.arguments else {
                return false;
            };
            args.args.iter().any(|arg| match arg {
                GenericArgument::Type(t) => (segment.ident == "Vec" && is_u8(t)) || holds_bytes(t),
                _ => false,
            })
        }),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for Types {
    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.declared.push(Declared {
            name: item.ident.to_string(),
            derives_debug: derives_debug(&item.attrs),
            holds_bytes: item.fields.iter().any(|f| holds_bytes(&f.ty)),
            file: self.file.clone(),
        });
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.declared.push(Declared {
            name: item.ident.to_string(),
            derives_debug: derives_debug(&item.attrs),
            holds_bytes: item
                .variants
                .iter()
                .any(|v| v.fields.iter().any(|f| holds_bytes(&f.ty))),
            file: self.file.clone(),
        });
        visit::visit_item_enum(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item.mac.path.is_ident("redacted_debug") {
            let text = item.mac.tokens.to_string();
            self.redacted.extend(
                text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .filter(|w| !w.is_empty())
                    .map(str::to_string),
            );
        }
        visit::visit_item_macro(self, item);
    }
}

fn scan_types(root: &Path) -> Types {
    let mut all = Types {
        file: String::new(),
        declared: Vec::new(),
        redacted: Vec::new(),
    };
    for path in rust_files(root) {
        all.file = path.display().to_string();
        let syntax = parse(&path).unwrap_or_else(|e| panic!("{e}"));
        all.visit_file(&syntax);
    }
    all
}

#[test]
fn no_derive_debug_on_request_types() {
    let types = scan_types(&manifest_dir().join("src"));

    // The wire module lists its request and response types in one macro that
    // writes `Type([redacted])`.
    assert!(
        types.redacted.iter().any(|n| n == "PutItemReq")
            && types.redacted.iter().any(|n| n == "RegisterFinishReq"),
        "the redacted types of the wire module were found: {:?}",
        types.redacted
    );
    let named: Vec<&str> = types
        .redacted
        .iter()
        .map(String::as_str)
        .chain(ALSO_REDACTED.iter().copied())
        .collect();

    let mut problems = Vec::new();
    for name in &named {
        let declarations: Vec<&Declared> =
            types.declared.iter().filter(|d| d.name == *name).collect();
        if declarations.is_empty() {
            problems.push(format!("`{name}` is listed as redacted but not declared"));
        }
        for declared in declarations {
            if declared.derives_debug {
                problems.push(format!(
                    "{}: `{name}` derives Debug; write it by hand and print `[redacted]`",
                    declared.file
                ));
            }
        }
    }
    // Any other type that holds bytes must write its Debug by hand too, unless
    // the bytes are known not to be secret.
    for declared in &types.declared {
        if declared.derives_debug
            && declared.holds_bytes
            && !DERIVED_DEBUG_ALLOWED.contains(&declared.name.as_str())
        {
            problems.push(format!(
                "{}: `{}` holds bytes and derives Debug",
                declared.file, declared.name
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// ---------------------------------------------------------------------------
// The check on the checks
// ---------------------------------------------------------------------------

#[test]
fn arch_test_detects_a_planted_violation() {
    // A module in a temporary directory, as a developer would add one.
    let dir = std::env::temp_dir().join(format!("ferret-test-arch-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("vault")).expect("a temporary directory");
    std::fs::write(
        dir.join("vault/planted.rs"),
        "use vole_kit::state::Core;\npub fn f(_: Core) {}\n",
    )
    .expect("a planted module");
    std::fs::write(dir.join("vault/clean.rs"), "use crate::state::VaultDb;\n").expect("clean");
    let found = scan_dir_names(&dir.join("vault"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        found
            .iter()
            .any(|f| f.contains("planted.rs") && f.contains("vole_kit::state")),
        "{found:?}"
    );
    assert!(found.iter().any(|f| f.contains("`Core`")), "{found:?}");
    assert!(!found.iter().any(|f| f.contains("clean.rs")), "{found:?}");

    // Each way of getting round the list, one by one.
    let violations = [
        "use vole_kit::state::Core;",
        "use vole_kit::{crypto::seal, auth};",
        "use vole_kit::crypto;",
        "use crate::state::FerretState;",
        "use crate::state::*;",
        "use crate::state::{VaultDb, Other};",
        "use crate::state as s;",
        "use crate::{state, other};",
        "use crate as root;",
        "use crate::*;",
        "use crate::auth::secrets::Secrets;",
        "fn f() { let _ = vole_kit::crypto::seal(); }",
        "fn f() { let _ = crate::state::Other::new(); }",
        "fn f() { let _ = \"session.key\"; }",
        "fn f() { let _ = \"the session_key file\"; }",
        "fn f() { println!(\"{}\", crate::state::Other); }",
        "fn f() { println!(\"{}\", \"session.key\"); }",
        "fn f() { format!(\"{}\", vole_kit::crypto::x); }",
        "struct S { k: Key }",
        "fn f(_: SignedCookieJar) {}",
        "fn f(_: PrivateCookieJar) {}",
        "fn f(_: axum::extract::State<FerretState>) {}",
        "type T = aws_lc_rs::Foo;",
        "use crate::auth::secrets;",
        "fn f(_: ServerKeys, _: StateSealKey) {}",
        "#[some(Core)] fn f() {}",
        "this does not parse",
        // The cookie-key handle.
        "fn f(_: axum::extract::State<SessionAuth>) {}",
        "fn f(_: axum::extract::State<crate::http::extract::SessionAuth>) {}",
        "fn f<S>(s: &S) { let _ = crate::http::extract::SessionAuth::from_ref(s); }",
        "use crate::http::extract::SessionAuth as Handle;",
        "use crate::http::extract::{SessionAuth as Handle};",
        "fn f<S>() where crate::http::extract::SessionAuth: Clone {}",
        "fn f<S>() where SessionAuth: FromRef<S> + Clone {}",
        "use crate::http::extract::AdminSession;",
        "use crate::http::extract::*;",
        "use crate::http::extract::{self};",
        "use crate::http::*;",
        "fn f() { let _ = crate::http::extract::AdminSession; }",
        "fn f() { format!(\"{}\", crate::http::extract::SessionAuth); }",
        // Ways to reach code the scan does not read.
        "#[path = \"../x.rs\"] mod x;",
        "#[cfg_attr(test, path = \"../x.rs\")] mod x;",
        "include!(\"../x.rs\");",
        "fn f() { let _ = include_str!(\"../a.txt\"); }",
        "fn f() { let _ = include_bytes!(\"../a.bin\"); }",
        "#[doc = include_str!(\"../README.md\")] fn f() {}",
        "extern crate vole_kit as vk;",
        "extern crate vole_kit;",
        "use vole_kit::*;",
        "use vole_kit::{auth::*, other};",
        "use crate::auth::*;",
        "use crate::auth::session::*;",
        "use super::super::state::Other;",
        "use super::state::Other;",
        "fn f() { let _ = super::super::state::Other; }",
        "fn f() { let _ = super::super::super::auth::secrets::Other; }",
        "fn f() { let _ = super::super::http::extract::AdminSession; }",
        "use crate::state::VaultDb as Core;",
        // Of `http::extract`, only the extractors and `caps`.
        "use crate::http::extract::Cap;",
        "use crate::http::extract::ProvenBody;",
        "impl crate::http::extract::ProvenBody for X {}",
        "use crate::http::extract::session_binding;",
        "use crate::http::extract::ScopedSessionX;",
        "use crate::http::extract::{caps, SessionClock};",
        "use crate::http::extract::{NONCE_HEADER, PROOF_HEADER};",
        "use crate::http::extract::SessionFacts;",
        "fn f<C: Cap>() {}",
        "struct M; impl Cap for M { const CAP: u8 = 0; }",
        "fn f(s: &S) { let _ = session_binding(&s.sid); }",
        "fn f() { let _ = crate::http::extract::session_binding; }",
        "fn f() { println!(\"{}\", crate::http::extract::ProvenBody::x); }",
        "fn f() { println!(\"{}\", crate::http::extract::ScopedSessionX); }",
        "fn f() { let _ = super::super::http::extract::Cap; }",
        // The library's proof checks, sign-in and nonces, and the nonces'
        // handle.
        "use ferret_server_auth::AuthContext;",
        "use ferret_server_auth::{authorize_signed, SignedPermit};",
        "fn f() { let _ = ferret_server_auth::authorize_replacement(a, b, c, d, e); }",
        "fn f() { let _ = issue_challenge(a, b, c, d, e, f, g); }",
        "fn f<S: ChallengeStore>(_: &S) {}",
        "fn f(_: &InMemoryChallengeStore) {}",
        "fn f() { let _ = ChallengeKey::new(a, b); }",
        "fn f() { let _ = login_start(a); }",
        "fn f() { let _ = login_finish(b); }",
        "fn f() { let _ = register_start(a); }",
        "fn f() { let _ = register_finish(b); }",
        "fn f() { let _ = ferret_core::verify_auth_proof(a); }",
        "fn f() { let _ = verify_recovery_proof(a); }",
        "fn f() { println!(\"{:?}\", AuthContext::new); }",
        "use crate::state::Challenges;",
        "fn f(_: crate::state::Challenges) {}",
        "use crate::auth::proofs::Proofs;",
        "fn f() { let _ = crate::auth::proofs::Proofs::from_ref; }",
        "fn f() { println!(\"{:?}\", crate::auth::proofs::Proofs::from_ref); }",
        // Permits, requests, the signed body, a fresh re-authentication and
        // the handle, built by hand.
        "fn f() { let _ = SignedPermit { a: 1 }; }",
        "fn f() { let _ = ferret_server_auth::ReplacePermit { a: 1 }; }",
        "fn f(b: WriteBasis) { let _ = WriteBasis { row_version: 9, ..b }; }",
        "fn f() { let _ = SignedRequest { a: 1 }; }",
        "fn f() { let _ = ReplaceRequest { a: 1 }; }",
        "fn f() { let _ = SignedBody { nonce, proof, bytes }; }",
        "fn f() { let _ = crate::http::extract::FreshReauth { reauth_at: 0 }; }",
        "fn f() { let _ = FreshReauth { reauth_at: i64::MAX }; }",
        "fn f() { let _ = crate::state::Proofs {}; }",
        "fn f() { let _ = vec![SignedPermit { a: 1 }]; }",
        "fn f() { println!(\"{:?}\", FreshReauth { reauth_at: 0 }); }",
        "fn f() { assert!(matches!(x, y if y == FreshReauth{reauth_at: 0})); }",
        "impl Default for FreshReauth { fn default() -> Self { Self { reauth_at: 0 } } }",
        "impl crate::state::Proofs { fn new() -> Self { Self {} } }",
        "type P = SignedPermit;",
        "type P = Option<ferret_server_auth::ReplacePermit>;",
        "use ferret_server_auth::SignedPermit as P;",
        "use crate::http::extract::FreshReauth as Fresh;",
        // Raw identifiers stand for the same names.
        "fn f() { let _ = ferret_server_auth::r#SignedPermit { a: 1 }; }",
        "use ferret_server_auth::r#AuthContext;",
        "fn f() { let _ = crate::state::r#FerretState::new(); }",
        "fn f(_: r#Cap) {}",
        "impl X for r#FreshReauth {}",
        "type P = r#ReplacePermit;",
        "use crate::http::r#extract::r#AdminSession;",
        "use ferret_server_auth::SignedPermit as r#P;\nuse crate::state::VaultDb as r#Core;",
        // An associated type that names a type built elsewhere.
        "impl T for X { type A = FreshReauth; }",
        "trait T { type A = SignedPermit; }",
        // `crate::http` without an item, which a later path could climb from.
        "use crate::http;",
        "use crate::http as h;",
        "use crate::http::{self as h};",
        "use crate::http::{self};",
        "use super::super::http;",
        "fn f() { let _ = super::http::extract::AdminSession; }",
        "fn f() { let _ = super::http::extract::SessionClock::now; }",
        // A macro defined in `vault/`.
        "macro_rules! m { ($t:ident) => { $t { reauth_at: 0 } }; }",
        "macro_rules! m { () => {}; }",
        // The machinery of device tokens, and their tables.
        "use crate::ids::TokenSecret;",
        "fn f(t: &TokenSecret) -> [u8; 32] { t.ath() }",
        "fn f() { let _ = \"SELECT device_id FROM ferret_devices\"; }",
        "fn f(c: &C) { c.execute(\"DELETE FROM ferret_access\", []); }",
        "use crate::http::extract::Credential;",
    ];
    for source in violations {
        assert!(
            !scan_names("planted.rs", source).is_empty(),
            "not detected: {source}"
        );
    }

    // What is allowed.
    let clean = [
        "use crate::state::VaultDb;",
        "use crate::{state::VaultDb, store::Store};",
        "use ferret_core::AccountId;",
        "fn f(db: crate::state::VaultDb) { let _ = crate::state::VaultDb::clone(&db); }",
        "/// Core, Key and session.key in the docs are prose.\nfn f() {}",
        "//! The module docs: crate::state::FerretState.\nfn f() {}",
        "fn f() { let _ = \"hello\"; println!(\"{}\", crate::state::VaultDb::new); }",
        // The one place `SessionAuth` may appear: the bound a route needs to
        // take a `VaultSession`.
        "use crate::http::extract::{SessionAuth, VaultSession};\npub fn routes<S>() -> Router<S> where S: Clone + Send + Sync + 'static, SessionAuth: FromRef<S> { Router::new() }",
        "pub fn routes<S>() -> Router<S> where S: Clone, crate::http::extract::SessionAuth: FromRef<S> { Router::new() }",
        "use crate::http::extract::VaultSession;",
        "use super::*;",
        "use super::{Store, quota::Limits};",
        "#[cfg(test)] mod tests { use super::*; }",
        "#[derive(Clone)] struct S;\n#[allow(clippy::too_many_arguments)] fn f() {}",
        "fn f() { let _ = super::helper(); }",
        // The extractors of the sensitive routes and the capability markers.
        "use crate::http::extract::{ScopedSession, FreshReauth, SignedBody, caps};",
        "use crate::http::extract::{SessionAuth, caps::PasswordPut};",
        "fn f(_: ScopedSession<caps::PasswordPut>, _: FreshReauth, _: SignedBody) {}",
        "fn f(_: crate::http::extract::ScopedSession<crate::http::extract::caps::Recover>) {}",
        "fn f() { println!(\"{:?}\", crate::http::extract::caps::Recover); }",
        "fn f() { tracing::info!(\"{}\", crate::http::extract::ScopedSession::<crate::http::extract::caps::PasswordPut>::from_request_parts); }",
        "fn f() { println!(\"{:?} {:?}\", crate::http::extract::FreshReauth::from_request_parts, crate::http::extract::SignedBody::parse); }",
        // The handle, used; and what a permit carries, read.
        "use crate::state::{Proofs, VaultDb};",
        "fn f(p: &crate::state::Proofs) -> R { p.signed(&s, &fresh, &body, caller, op, &account) }",
        "fn f(p: &Proofs) -> R { p.password_put(&s, &fresh, &body, caller, &state, |b| parse(b)) }",
        "fn f(permit: SignedPermit) -> u64 { let SignedPermit { basis, .. } = permit; basis.row_version }",
        "fn f(permit: &ReplacePermit) -> bool { permit.new_pk_r.is_some() }",
        "fn f(fresh: FreshReauth) -> i64 { fresh.reauth_at }",
        "fn f() { println!(\"{}\", MyFreshReauth { a: 1 }.a); }",
        "struct MySignedBody { a: u8 }\nfn f() -> MySignedBody { MySignedBody { a: 1 } }",
        // Raw identifiers of allowed names, and other `http` modules.
        "use crate::state::r#VaultDb;",
        "fn f(_: crate::http::extract::r#ScopedSession<crate::http::extract::caps::r#Recover>) {}",
        "use crate::http::headers::NO_STORE;",
        "fn f() { let _ = r#match_this(); }",
        "impl T for X { type A = u8; }",
        // The extractor of a route that takes a cookie or a device token.
        "use crate::http::extract::VaultCaller;",
    ];
    for source in clean {
        let found = scan_names("clean.rs", source);
        assert!(found.is_empty(), "false alarm for {source}: {found:?}");
    }

    // The shape check has its own plants.
    for source in [
        "pub fn routes() -> Router<FerretState> { Router::new() }",
        "pub fn routes() -> Router { Router::new() }",
        "pub fn routes<S>() -> Router<()> { Router::new() }",
        "pub fn routes<S>() -> Router<S> { Router::new().with_state(1) }",
    ] {
        assert!(
            !scan_shapes("planted.rs", source).0.is_empty(),
            "not detected: {source}"
        );
    }
    let (found, checked) = scan_shapes(
        "clean.rs",
        "pub fn routes<S>() -> Router<S> where S: Clone { Router::new() }",
    );
    assert!(found.is_empty() && checked == 1, "{found:?}");
}

#[test]
fn sharing_modules_do_not_name_forbidden_identifiers() {
    let dir = manifest_dir().join("src/sharing");
    let files: Vec<String> = rust_files(&dir)
        .iter()
        .map(|p| {
            p.file_name()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for module in ["mod.rs", "store.rs", "keys.rs", "lookup.rs", "contacts.rs"] {
        assert!(
            files.iter().any(|name| name == module),
            "{module} is under the scan"
        );
    }
    let found = scan_dir_names(&dir);
    assert!(
        found.is_empty(),
        "the sharing modules cross the boundary:\n{}",
        found.join("\n")
    );

    // A planted copy of `keys.rs` that names the application state, or builds
    // a fresh re-authentication by hand, is caught by the same scan.
    let copy =
        std::env::temp_dir().join(format!("ferret-test-arch-sharing-{}", std::process::id()));
    std::fs::create_dir_all(copy.join("sharing")).expect("a temporary directory");
    let keys = std::fs::read_to_string(dir.join("keys.rs")).expect("keys.rs");
    let at = keys
        .lines()
        .take_while(|line| line.starts_with("//!"))
        .count();
    for planted in [
        "use crate::state::FerretState;",
        "fn f() -> crate::http::extract::FreshReauth { crate::http::extract::FreshReauth { sid: x, reauth_at: 0 } }",
        "fn f(_: crate::auth::tokens::DeviceAuth) {}",
        "fn f() { let _ = crate::http::extract::session_binding; }",
    ] {
        let mut lines: Vec<&str> = keys.lines().collect();
        lines.insert(at, planted);
        std::fs::write(copy.join("sharing/keys.rs"), lines.join("\n")).expect("a planted copy");
        let found = scan_dir_names(&copy.join("sharing"));
        assert!(
            found.iter().any(|f| f.contains("keys.rs")),
            "{planted}: {found:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&copy);
}

#[test]
fn sharing_routes_are_generic_over_the_state() {
    let mut found = Vec::new();
    let mut checked = 0;
    for path in rust_files(&manifest_dir().join("src/sharing")) {
        let source = std::fs::read_to_string(&path).expect("a source file");
        let (hits, count) = scan_shapes(&path.display().to_string(), &source);
        found.extend(hits);
        checked += count;
    }
    assert!(
        found.is_empty(),
        "sharing routes must be `fn routes<S>() -> Router<S>`:\n{}",
        found.join("\n")
    );
    assert!(checked >= 4, "the route functions were found ({checked})");
}

#[test]
fn arch_test_covers_the_new_vault_modules() {
    let dir = manifest_dir().join("src/vault");
    let scanned: Vec<String> = rust_files(&dir)
        .iter()
        .map(|p| {
            p.file_name()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for module in [
        "notify.rs",
        "rate.rs",
        "retention.rs",
        "validate.rs",
        "batch.rs",
        "checkpoint.rs",
        "events.rs",
        "reconcile.rs",
    ] {
        assert!(
            scanned.iter().any(|name| name == module),
            "{module} is under the scan"
        );
        // Each one passes the scan as it is.
        let source = std::fs::read_to_string(dir.join(module)).expect("a source file");
        assert!(
            scan_names(module, &source).is_empty(),
            "{module}: {:?}",
            scan_names(module, &source)
        );
    }

    // A copy of `rate.rs` that names the application state is caught by the
    // same scan, in a directory laid out like `src/vault`.
    let copy = std::env::temp_dir().join(format!("ferret-test-arch-new-{}", std::process::id()));
    std::fs::create_dir_all(copy.join("vault")).expect("a temporary directory");
    let rate = std::fs::read_to_string(dir.join("rate.rs")).expect("rate.rs");
    // The line goes below the module documentation, which must come first.
    let at = rate
        .lines()
        .take_while(|line| line.starts_with("//!"))
        .count();
    let mut lines: Vec<&str> = rate.lines().collect();
    lines.insert(at, "use crate::state::FerretState;");
    std::fs::write(copy.join("vault/rate.rs"), lines.join("\n")).expect("a planted copy");
    let found = scan_dir_names(&copy.join("vault"));
    let _ = std::fs::remove_dir_all(&copy);
    assert!(
        found
            .iter()
            .any(|f| f.contains("rate.rs") && f.contains("FerretState")),
        "{found:?}"
    );
}

#[test]
fn arch_test_keeps_secrets_out_of_the_new_vault_modules() {
    let dir = manifest_dir().join("src/vault");
    let scanned: Vec<String> = rust_files(&dir)
        .iter()
        .map(|p| {
            p.file_name()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let new_modules = [
        "unlock_write.rs",
        "password.rs",
        "recover.rs",
        "recovery.rs",
        "import.rs",
    ];
    for module in new_modules {
        assert!(
            scanned.iter().any(|name| name == module),
            "{module} is under the scan"
        );
        // Each one passes the scan as it is, and the route functions among
        // them are generic over the state.
        let source = std::fs::read_to_string(dir.join(module)).expect("a source file");
        assert!(
            scan_names(module, &source).is_empty(),
            "{module}: {:?}",
            scan_names(module, &source)
        );
        let (found, _) = scan_shapes(module, &source);
        assert!(found.is_empty(), "{module}: {found:?}");
    }

    // The same stubs with the application state, the kit's core state, the
    // server's secrets or the cookie key named in them are caught by the same
    // scan, in a directory laid out like `src/vault`.
    let copy = std::env::temp_dir().join(format!("ferret-test-arch-m3-{}", std::process::id()));
    std::fs::create_dir_all(copy.join("vault")).expect("a temporary directory");
    for (module, planted) in [
        ("password.rs", "use crate::state::FerretState;"),
        ("recover.rs", "use crate::auth::secrets::Secrets;"),
        ("recovery.rs", "use vole_kit::state::Core;"),
        ("import.rs", "use axum_extra::extract::cookie::Key;"),
        ("unlock_write.rs", "const FILE: &str = \"session.key\";"),
    ] {
        let source = std::fs::read_to_string(dir.join(module)).expect("a source file");
        // The line goes below the module documentation, which must come first.
        let at = source
            .lines()
            .take_while(|line| line.starts_with("//!"))
            .count();
        let mut lines: Vec<&str> = source.lines().collect();
        lines.insert(at, planted);
        let path = copy.join("vault").join(module);
        std::fs::write(&path, lines.join("\n")).expect("a planted copy");
        let found = scan_dir_names(&copy.join("vault"));
        std::fs::remove_file(&path).expect("remove the copy");
        assert!(
            found.iter().any(|f| f.contains(module)),
            "not detected in {module}: {found:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&copy);

    // The narrow handles of the state may be named, and nothing else of it.
    for clean in [
        "use crate::state::{BackupStatus, ImportWindows, Proofs, VaultDb};",
        "fn f(_: crate::state::Proofs, _: crate::state::BackupStatus) {}",
        "fn f() { println!(\"{}\", crate::state::ImportWindows::new); }",
    ] {
        assert!(scan_names("clean.rs", clean).is_empty(), "{clean}");
    }
    for planted in [
        "use crate::state::{Proofs, FerretState};",
        "use crate::state::ProofsAndMore;",
        "use crate::state::*;",
        "use crate::state::Challenges;",
        "fn f() { println!(\"{}\", crate::state::FerretState::new); }",
        "fn f() { println!(\"{}\", crate::state::ProofsX::new); }",
        "fn f() { println!(\"{}\", crate::state::Challenges::new); }",
    ] {
        assert!(!scan_names("planted.rs", planted).is_empty(), "{planted}");
    }

    // The handles the new routes take (proof checks, import windows, backup
    // status) come out of the state through `FromRef`, like the others. The
    // proof checks are built in `auth::proofs`, and `crate::state` only
    // re-exports them.
    let state = std::fs::read_to_string(manifest_dir().join("src/state.rs")).expect("state.rs");
    for handle in ["ImportWindows", "BackupStatus"] {
        assert!(
            state.contains(&format!("impl FromRef<FerretState> for {handle}")),
            "{handle}"
        );
    }
    let proofs =
        std::fs::read_to_string(manifest_dir().join("src/auth/proofs.rs")).expect("proofs.rs");
    assert!(proofs.contains("impl FromRef<FerretState> for Proofs"));
    assert!(state.contains("pub use crate::auth::proofs::Proofs;"));
}

// ---------------------------------------------------------------------------
// The proof checks: built in one place, three methods, nothing handed out
// ---------------------------------------------------------------------------

/// The last segment of a type path, through one reference: `&FreshReauth` is
/// `FreshReauth`.
fn type_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Reference(r) => type_name(&r.elem),
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

/// Every struct literal and every `impl` of `Proofs`, file by file.
struct ProofsBuilt {
    file: String,
    found: Vec<String>,
    /// Inside an `impl` of `Proofs`, where `Self { .. }` would make one.
    in_impl: bool,
}

impl<'ast> Visit<'ast> for ProofsBuilt {
    fn visit_expr_struct(&mut self, expr: &'ast syn::ExprStruct) {
        if expr
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "Proofs" || (self.in_impl && s.ident == "Self"))
        {
            self.found.push(format!(
                "{}: builds `{}`",
                self.file,
                quote_path(&expr.path)
            ));
        }
        visit::visit_expr_struct(self, expr);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if type_name(&item.self_ty).as_deref() == Some("Proofs") {
            let what = item
                .trait_
                .as_ref()
                .map_or_else(|| "inherent".to_string(), |(path, _)| quote_path(path));
            self.found
                .push(format!("{}: impl {what} for Proofs", self.file));
            let outer = self.in_impl;
            self.in_impl = true;
            visit::visit_item_impl(self, item);
            self.in_impl = outer;
            return;
        }
        let outer = self.in_impl;
        self.in_impl = false;
        visit::visit_item_impl(self, item);
        self.in_impl = outer;
    }
}

fn quote_path(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

#[test]
fn proofs_is_built_only_in_auth_proofs_and_hands_out_nothing() {
    let path = manifest_dir().join("src/auth/proofs.rs");
    let syntax = parse(&path).unwrap_or_else(|e| panic!("{e}"));

    // The struct: private fields only, and no derive that could make one
    // (`Default`, `Deserialize`) or print one.
    let item = syntax
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(s) if s.ident == "Proofs" => Some(s),
            _ => None,
        })
        .expect("struct Proofs in auth/proofs.rs");
    assert!(!item.fields.is_empty(), "Proofs holds its parts");
    for field in &item.fields {
        assert!(
            matches!(field.vis, syn::Visibility::Inherited),
            "a field of Proofs is not private: {:?}",
            field.ident
        );
    }
    let mut derives = Vec::new();
    for attr in &item.attrs {
        if attr.path().is_ident("derive") {
            let _ = attr.parse_nested_meta(|meta| {
                derives.push(quote_path(&meta.path));
                Ok(())
            });
        }
    }
    assert_eq!(derives, ["Clone"], "the derives of Proofs");

    // The methods: exactly four are public, none of them or of the private
    // ones makes a `Proofs`, and the two sensitive ones of a full session
    // take a `&FreshReauth`, while the recovery and the upload of the user
    // keys (signed, not sensitive, Spec: Fase 1 § 4.6) do not.
    let mut public = Vec::new();
    for item in &syntax.items {
        let syn::Item::Impl(block) = item else {
            continue;
        };
        if block.trait_.is_some() || type_name(&block.self_ty).as_deref() != Some("Proofs") {
            continue;
        }
        for item in &block.items {
            let syn::ImplItem::Fn(method) = item else {
                assert!(
                    !matches!(item, syn::ImplItem::Const(_) | syn::ImplItem::Type(_)),
                    "Proofs has only methods"
                );
                continue;
            };
            let name = method.sig.ident.to_string();
            if let ReturnType::Type(_, ty) = &method.sig.output {
                let returned = type_name(ty);
                assert!(
                    !matches!(returned.as_deref(), Some("Self" | "Proofs")),
                    "Proofs::{name} makes a Proofs"
                );
            }
            if matches!(method.vis, syn::Visibility::Inherited) {
                continue;
            }
            let takes_fresh = method.sig.inputs.iter().any(|arg| {
                matches!(arg, syn::FnArg::Typed(t)
                    if matches!(&*t.ty, Type::Reference(_))
                        && type_name(&t.ty).as_deref() == Some("FreshReauth"))
            });
            public.push((name, takes_fresh));
        }
    }
    public.sort();
    assert_eq!(
        public,
        [
            ("password_put".to_string(), true),
            ("recover".to_string(), false),
            ("signed".to_string(), true),
            ("user_keys_put".to_string(), false),
        ],
        "the public methods of Proofs, and whether each needs a fresh re-authentication"
    );

    // Where a `Proofs` is made or given an `impl`: its own module only, and
    // there only `FromRef` (the one way to get one) and a `Debug` by hand.
    let mut found = Vec::new();
    for file in rust_files(&manifest_dir().join("src")) {
        let syntax = parse(&file).unwrap_or_else(|e| panic!("{e}"));
        let mut built = ProofsBuilt {
            file: file
                .strip_prefix(manifest_dir())
                .unwrap_or(&file)
                .display()
                .to_string()
                .replace('\\', "/"),
            found: Vec::new(),
            in_impl: false,
        };
        built.visit_file(&syntax);
        found.extend(built.found);
    }
    found.sort();
    assert_eq!(
        found,
        [
            "src/auth/proofs.rs: builds `Proofs`",
            "src/auth/proofs.rs: impl FromRef for Proofs",
            "src/auth/proofs.rs: impl fmt::Debug for Proofs",
            "src/auth/proofs.rs: impl inherent for Proofs",
        ],
        "a Proofs is made only by its FromRef"
    );

    // A vault module that tried to make one is caught by the name scan, in a
    // directory laid out like `src/vault`.
    let copy = std::env::temp_dir().join(format!("ferret-test-arch-proofs-{}", std::process::id()));
    std::fs::create_dir_all(copy.join("vault")).expect("a temporary directory");
    let source =
        std::fs::read_to_string(manifest_dir().join("src/vault/password.rs")).expect("password.rs");
    for planted in [
        "fn forged() -> Proofs { Proofs {} }",
        "fn forged() -> crate::auth::proofs::Proofs { todo!() }",
        "fn forged() -> crate::state::Proofs { crate::state::Proofs::from_ref(&state()) }\nfn state() -> crate::state::FerretState { todo!() }",
    ] {
        let path = copy.join("vault/password.rs");
        std::fs::write(&path, format!("{source}\n{planted}\n")).expect("a planted copy");
        let found = scan_dir_names(&copy.join("vault"));
        std::fs::remove_file(&path).expect("remove the copy");
        assert!(
            found.iter().any(|f| f.contains("password.rs")),
            "not detected: {planted}"
        );
    }
    let _ = std::fs::remove_dir_all(&copy);
}

// ---------------------------------------------------------------------------
// Device tokens: the vault modules never handle one themselves
// ---------------------------------------------------------------------------

#[test]
fn arch_test_forbids_vault_modules_from_naming_token_tables() {
    for table in ["ferret_devices", "ferret_access", "ferret_refresh"] {
        for planted in [
            format!("fn f() {{ let _ = \"SELECT * FROM {table}\"; }}"),
            format!("const SQL: &str = \"UPDATE {table} SET x = 1\";"),
            format!("fn f(c: &C) {{ c.execute(\"DELETE FROM {table} WHERE 1\", []); }}"),
            format!("fn f() {{ println!(\"{{}}\", \"{table}\"); }}"),
            format!("fn f() {{ let _ = format!(\"SELECT 1 FROM {table}\"); }}"),
        ] {
            let found = scan_names("planted.rs", &planted);
            assert!(
                found.iter().any(|f| f.contains(table)),
                "not detected: {planted}: {found:?}"
            );
        }
    }
    // The tables of the vault and the sessions are named as before.
    for clean in [
        "fn f() { let _ = \"SELECT 1 FROM ferret_accounts\"; }",
        "fn f() { let _ = \"SELECT 1 FROM ferret_items WHERE vault_id = ?1\"; }",
        "fn f() { let _ = \"SELECT 1 FROM ferret_sessions\"; }",
    ] {
        let found = scan_names("clean.rs", clean);
        assert!(found.is_empty(), "false alarm for {clean}: {found:?}");
    }
    // And no vault module names one now.
    let found = scan_dir_names(&manifest_dir().join("src/vault"));
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn arch_test_forbids_vault_modules_from_naming_token_machinery() {
    for planted in [
        "use crate::auth::tokens::DeviceAuth;",
        "fn f(_: crate::auth::tokens::DeviceAuth) {}",
        "fn f<S>(s: &S) { let _ = DeviceAuth::from_ref(s); }",
        "use crate::auth::dpop::JtiCache;",
        "fn f(_: &JtiCache) {}",
        "use crate::auth::refresh::RefreshGrace;",
        "fn f(_: std::sync::Arc<RefreshGrace>) {}",
        "use crate::ids::TokenSecret;",
        "fn f(t: &crate::ids::TokenSecret) -> String { t.to_wire() }",
        "fn f() { let _ = TokenSecret::from_wire(\"x\"); }",
        "use crate::auth::tokens::IssuedTokens;",
        "fn f(_: IssuedTokens) {}",
        "fn f() { let _ = crate::auth::tokens::issue_access(a, b); }",
        "fn f() { let _ = issue_for_new_device(a, b); }",
        "fn f() { let _ = crate::auth::tokens::lookup_access(a, b); }",
        "use crate::auth::tokens::{lookup_access as find};",
        "fn f() { println!(\"{:?}\", TokenSecret::random); }",
        "#[some(DeviceAuth)] fn f() {}",
        "fn f() { let _ = r#TokenSecret::from_wire(\"x\"); }",
        // The token modules by path, whatever the item is called.
        "use crate::auth::devices::revoke;",
        "fn f() { crate::auth::dpop::verify(a, b, 0); }",
        "fn f() { let _ = crate::auth::tokens::AccessLookup::Expired; }",
        "use crate::auth::refresh::spawn_purge;",
        "use crate::auth::device_login;",
        "use crate::auth::{devices::still_valid, session::Origin};",
        "fn f() { let _ = super::super::auth::devices::insert(a); }",
        "use super::super::auth::tokens::AccessRow;",
        "fn f() { println!(\"{:?}\", crate::auth::dpop::Expect); }",
        "fn f() { format!(\"{}\", super::auth::refresh::GRACE_SECS); }",
        // `crate::auth` without an item, from which a later path could climb.
        "use crate::auth;",
        "use crate::auth as a;",
        "use crate::auth::{self};",
        "use super::super::auth;",
    ] {
        assert!(
            !scan_names("planted.rs", planted).is_empty(),
            "not detected: {planted}"
        );
    }
    // A name that only starts like one of them is not one of them.
    for clean in [
        "fn f(_: MyTokenSecretless) {}",
        "fn f() { let _ = issue_access_log(); }",
        "use crate::ids::TokenHash;",
        // The session helpers the stream uses stay allowed.
        "use crate::auth::session::{Origin, still_valid};",
        "fn f() { let _ = crate::auth::session::still_valid; }",
    ] {
        let found = scan_names("clean.rs", clean);
        assert!(found.is_empty(), "false alarm for {clean}: {found:?}");
    }

    // The types of the machinery that hold a key's thumbprint or a token write
    // their `Debug` by hand (or have none), so `{:?}` never prints `jkt`.
    let types = scan_types(&manifest_dir().join("src"));
    for name in [
        "AccessRow",
        "VerifiedProof",
        "NewDevice",
        "TokenSecret",
        "IssuedTokens",
        "DeviceAuth",
    ] {
        let declared: Vec<&Declared> = types.declared.iter().filter(|d| d.name == name).collect();
        assert_eq!(declared.len(), 1, "{name} is declared once");
        assert!(!declared[0].derives_debug, "{name} derives Debug");
    }
    for name in ["AccessRow", "VerifiedProof", "NewDevice", "TokenSecret"] {
        assert!(
            types
                .declared
                .iter()
                .any(|d| d.name == name && d.holds_bytes),
            "{name} is seen as holding bytes, so a derived Debug would be caught"
        );
    }
    // The row hash may derive it: it is a hash of a random value, as the
    // session row's is.
    assert!(
        types
            .declared
            .iter()
            .any(|d| d.name == "TokenHash" && d.derives_debug && d.holds_bytes)
    );
}

#[test]
fn arch_allows_vault_caller_as_an_extractor() {
    for clean in [
        "use crate::http::extract::VaultCaller;",
        "use crate::http::extract::{SessionAuth, VaultCaller, VaultSession};",
        "fn f(_: crate::http::extract::VaultCaller) {}",
        "fn f(caller: &crate::http::extract::VaultCaller) -> bool { caller.still_valid(1) }",
        "fn f() { println!(\"{:?}\", crate::http::extract::VaultCaller::from_request_parts); }",
    ] {
        let found = scan_names("clean.rs", clean);
        assert!(found.is_empty(), "false alarm for {clean}: {found:?}");
    }
    // What the caller holds inside, and anything else of `http::extract`, is
    // still refused.
    for planted in [
        "use crate::http::extract::Credential;",
        "fn f(_: crate::http::extract::Credential) {}",
        "use crate::http::extract::{VaultCaller, Credential};",
        "use crate::http::extract::VaultCallerX;",
        "fn f() { println!(\"{:?}\", crate::http::extract::Credential::Token); }",
    ] {
        assert!(
            !scan_names("planted.rs", planted).is_empty(),
            "not detected: {planted}"
        );
    }
}
