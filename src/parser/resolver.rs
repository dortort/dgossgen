use std::collections::{HashMap, HashSet};
use std::iter::Peekable;
use std::str::Chars;

use super::ast::ArgInstruction;

/// Internal marker the parser substitutes for an escaped `\$` in an ENV value so
/// resolution treats it as a literal `$` instead of a variable reference. Uses a
/// Unicode noncharacter (never valid for interchange) to avoid colliding with
/// real Dockerfile text.
pub(crate) const ESCAPED_DOLLAR: char = '\u{FDD0}';

/// Process a Dockerfile instruction argument as a shell-like *word*, the way
/// BuildKit's lexer (`frontend/dockerfile/shell/lex.go`) does for the arguments
/// of `WORKDIR`, `USER`, `EXPOSE`, `VOLUME`, `COPY`/`ADD` destinations and `ARG`
/// defaults: surrounding quotes are removed, a single-quoted span is fully
/// literal (no expansion, no escapes), and double-quoted and unquoted spans
/// honour backslash escapes.
///
/// Variable references are left in place for
/// [`VariableResolver::resolve_checked`] to expand afterwards; a `$` that must
/// stay literal — single-quoted, or an escaped `\$` — is emitted as the
/// [`ESCAPED_DOLLAR`] marker so resolution does not expand it. This replaces the
/// earlier quote-unaware escaping pass, so it must run on the raw argument before
/// resolution, never on an already-decoded value.
///
/// `escape` is the Dockerfile's active escape character (`\` by default, `` ` ``
/// under a `# escape=` directive). Outside single quotes it introduces an escape;
/// the *other* character is then an ordinary literal, so a backtick-escaped
/// Windows path like `C:\app` keeps its backslashes instead of being mangled.
pub(crate) fn process_word(input: &str, escape: char) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            process_single_quote(&mut chars, &mut out);
        } else if ch == '"' {
            process_double_quote(&mut chars, &mut out, escape);
        } else if ch == escape {
            // Outside quotes the escape character escapes the next character: an
            // escaped `$` stays literal, any other char simply loses its escape,
            // and a trailing escape character is dropped.
            match chars.next() {
                Some('$') => out.push(ESCAPED_DOLLAR),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            // A live `$` reference and every other character pass through for the
            // resolver. Raw Dockerfile text never contains the marker itself.
            out.push(ch);
        }
    }
    out
}

/// Copy a single-quoted span verbatim up to the closing `'`. Nothing is special
/// inside single quotes, so a literal `$` is emitted as the marker to keep it
/// from expanding. An unterminated span keeps whatever was read.
fn process_single_quote(chars: &mut Peekable<Chars<'_>>, out: &mut String) {
    for c in chars.by_ref() {
        if c == '\'' {
            return;
        }
        out.push(if c == '$' { ESCAPED_DOLLAR } else { c });
    }
}

/// Copy a double-quoted span up to the closing `"`. BuildKit honours the escape
/// character here only before `$`, `"` and the escape character itself; before
/// any other character it is literal. A `$` stays live for the resolver. An
/// unterminated span keeps whatever was read.
fn process_double_quote(chars: &mut Peekable<Chars<'_>>, out: &mut String, escape: char) {
    while let Some(c) = chars.next() {
        if c == '"' {
            return;
        } else if c == escape {
            match chars.peek().copied() {
                Some('$') => {
                    out.push(ESCAPED_DOLLAR);
                    chars.next();
                }
                Some('"') => {
                    out.push('"');
                    chars.next();
                }
                Some(next) if next == escape => {
                    out.push(escape);
                    chars.next();
                }
                _ => out.push(escape),
            }
        } else {
            out.push(c);
        }
    }
}

/// Outcome of resolving a string against the variables in scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub value: String,
    /// An undefined, defaultless reference was left verbatim in `value`.
    pub unresolved: bool,
    /// A secret-derived variable was substituted into `value`.
    pub secret: bool,
}

/// Docker's predefined proxy args: usable without an `ARG`, so a supplied value binds immediately.
const PROXY_BUILD_ARGS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "NO_PROXY",
    "no_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// BuildKit's automatic platform args: in global scope only, so a stage must redeclare one with `ARG`.
const PLATFORM_BUILD_ARGS: &[&str] = &[
    "TARGETPLATFORM",
    "TARGETOS",
    "TARGETARCH",
    "TARGETVARIANT",
    "BUILDPLATFORM",
    "BUILDOS",
    "BUILDARCH",
    "BUILDVARIANT",
];

/// Resolve ARG/ENV variable references in a stage.
/// Best-effort substitution: unknown variables remain as ${VAR} literals.
#[derive(Default)]
pub struct VariableResolver {
    vars: HashMap<String, String>,
    /// Names locked by a build-arg or ENV, outranking an ARG default (a re-declared one may win).
    locked: HashSet<String>,
    /// Names set to an unknown value (e.g. `ENV DIR=$MISSING`). The value may be
    /// empty or non-empty (a base-image `$JAVA_HOME`, a literal prefix), so no
    /// expansion form is safe; every reference resolves unresolved, no defaults.
    tainted: HashSet<String>,
    /// Names whose value came from a secret-named build-arg, directly or via another binding.
    secret: HashSet<String>,
    /// `--build-arg` values that enter scope only at their global or stage `ARG` declaration.
    supplied_build_args: HashMap<String, SuppliedBuildArg>,
    /// Values of ARGs declared before the first `FROM`. Docker keeps these out of
    /// every stage body: they resolve only for `FROM` lines (and other global
    /// ARG defaults) unless a stage redeclares the name with a bare `ARG NAME`.
    global_vars: HashMap<String, String>,
    /// Names in [`VariableResolver::global_vars`] whose value is secret-derived.
    global_secret: HashSet<String>,
}

/// A `--build-arg` value held until its `ARG` declaration, with its secret-name flag.
struct SuppliedBuildArg {
    value: String,
    secret: bool,
}

impl VariableResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold CLI --build-arg values until their `ARG` (proxy args bind now); `is_secret` keys are secret.
    pub fn load_build_args(&mut self, args: &[(String, String)], is_secret: impl Fn(&str) -> bool) {
        for (k, v) in args {
            let secret = is_secret(k);
            if PROXY_BUILD_ARGS.contains(&k.as_str()) {
                self.bind(k, v.clone(), secret);
                self.locked.insert(k.clone());
            } else {
                self.supplied_build_args.insert(
                    k.clone(),
                    SuppliedBuildArg {
                        value: v.clone(),
                        secret,
                    },
                );
            }
        }
    }

    /// Whether a `--build-arg` value was supplied for `name` (whether or not it is yet in scope).
    pub fn has_supplied_build_arg(&self, name: &str) -> bool {
        self.supplied_build_args.contains_key(name)
    }

    /// Look up `name` and its secret flag.
    ///
    /// Stage-body scope (`global_scope == false`) sees only the stage's own
    /// bindings in `vars`. Global scope (a `FROM` line or a global ARG default)
    /// additionally sees the global ARGs and, for a supplied platform arg, the
    /// held build-arg value — neither of which is visible in a stage body without
    /// an `ARG` redeclaration.
    fn lookup(&self, name: &str, global_scope: bool) -> Option<(&str, bool)> {
        if !global_scope {
            return self
                .vars
                .get(name)
                .map(|val| (val.as_str(), self.secret.contains(name)));
        }
        if let Some(val) = self.global_vars.get(name) {
            return Some((val, self.global_secret.contains(name)));
        }
        // Proxy args are bound (and locked) into `vars` at load time and resolve
        // everywhere, so a `FROM` line still sees them.
        if let Some(val) = self.vars.get(name) {
            return Some((val, self.secret.contains(name)));
        }
        if PLATFORM_BUILD_ARGS.contains(&name) {
            return self
                .supplied_build_args
                .get(name)
                .map(|arg| (arg.value.as_str(), arg.secret));
        }
        None
    }

    /// Look up a global ARG value and its secret flag (owned, for rebinding into a stage).
    fn global_lookup(&self, name: &str) -> Option<(String, bool)> {
        self.global_vars
            .get(name)
            .map(|val| (val.clone(), self.global_secret.contains(name)))
    }

    /// Bind a value into the global scope, overwriting any prior global value.
    fn global_bind(&mut self, name: &str, value: String, secret: bool) {
        self.global_vars.insert(name.to_string(), value);
        if secret {
            self.global_secret.insert(name.to_string());
        } else {
            self.global_secret.remove(name);
        }
    }

    /// Bind a supplied build arg into scope, locked and carrying its secret flag.
    fn bind_supplied_build_arg(&mut self, name: &str) -> bool {
        let Some(arg) = self.supplied_build_args.get(name) else {
            return false;
        };
        let (value, secret) = (arg.value.clone(), arg.secret);
        self.bind(name, value, secret);
        self.locked.insert(name.to_string());
        self.tainted.remove(name);
        true
    }

    /// Load pre-FROM ARG defaults in order, so one default may reference an earlier global.
    ///
    /// Global ARGs are bound into the global scope only. They resolve for `FROM`
    /// lines and for later global ARG defaults, but stay out of every stage body
    /// until a stage redeclares the name (see [`VariableResolver::declare_arg`]).
    pub fn load_global_args(&mut self, args: &[ArgInstruction], escape: char) {
        for arg in args {
            // A `--build-arg` value enters global scope (and overrides the default)
            // the moment the name is declared globally; it is still held in
            // `supplied_build_args` so a later stage redeclaration can bind it too.
            if let Some(supplied) = self.supplied_build_args.get(&arg.name) {
                let (value, secret) = (supplied.value.clone(), supplied.secret);
                self.global_bind(&arg.name, value, secret);
                continue;
            }
            // A proxy arg is already bound+locked in `vars` and resolves for `FROM`
            // via the stage-independent fallback in `lookup`, so leave it there.
            if self.locked.contains(&arg.name) {
                continue;
            }
            if let Some(default) = &arg.default {
                let resolved = self.resolve_checked_inner(&process_word(default, escape), true);
                if resolved.unresolved {
                    self.global_vars.remove(&arg.name);
                    self.global_secret.remove(&arg.name);
                } else {
                    self.global_bind(&arg.name, resolved.value, resolved.secret);
                }
            }
        }
    }

    /// Declare a stage ARG: an ENV lock wins, then a supplied build arg, then the
    /// stage default. A bare `ARG NAME` (no default) brings the global ARG value
    /// into stage scope, overriding any value inherited from a parent stage
    /// (matching BuildKit's global-over-parent precedence).
    pub fn declare_arg(&mut self, name: &str, default: Option<&str>, secret: bool) {
        if self.locked.contains(name) {
            return;
        }
        if self.bind_supplied_build_arg(name) {
            return;
        }
        match default {
            Some(val) => self.bind(name, val.to_string(), secret),
            None => {
                if let Some((value, global_secret)) = self.global_lookup(name) {
                    self.bind(name, value, global_secret);
                }
            }
        }
    }

    /// Whether a name is locked (so a failed re-declaration isn't treated as unresolved).
    pub fn is_locked(&self, name: &str) -> bool {
        self.locked.contains(name)
    }

    /// Bind an ENV value, overwriting any prior binding and locking it against a later ARG.
    pub fn set_var(&mut self, key: &str, value: &str, secret: bool) {
        self.bind(key, value.to_string(), secret);
        self.locked.insert(key.to_string());
        self.tainted.remove(key);
    }

    fn bind(&mut self, key: &str, value: String, secret: bool) {
        self.vars.insert(key.to_string(), value);
        if secret {
            self.secret.insert(key.to_string());
        } else {
            self.secret.remove(key);
        }
    }

    /// Remove a binding and its lock/taint; used when an ARG re-declaration was unresolved.
    pub fn unset(&mut self, key: &str) {
        self.locked.remove(key);
        self.tainted.remove(key);
        self.secret.remove(key);
        self.vars.remove(key);
    }

    /// Mark a var set-but-unknown (unresolvable ENV); locks the name but resolves unresolved.
    pub fn taint(&mut self, key: &str) {
        self.vars.remove(key);
        self.secret.remove(key);
        self.locked.insert(key.to_string());
        self.tainted.insert(key.to_string());
    }

    /// Resolve ${VAR} and $VAR references in a string (stage-body scope).
    pub fn resolve(&self, input: &str) -> String {
        self.resolve_checked(input).value
    }

    /// Resolve a `FROM` image in global scope, where a supplied platform arg needs no `ARG`.
    pub fn resolve_image(&self, input: &str) -> Resolution {
        self.resolve_checked_inner(input, true)
    }

    /// Like [`VariableResolver::resolve`], also flagging unresolved and secret-derived references.
    pub fn resolve_checked(&self, input: &str) -> Resolution {
        self.resolve_checked_inner(input, false)
    }

    /// Resolve `${VAR}`/`$VAR` references, in global scope when `global_scope` is set.
    fn resolve_checked_inner(&self, input: &str, global_scope: bool) -> Resolution {
        let mut result = String::with_capacity(input.len());
        let mut unresolved = false;
        let mut secret = false;
        let mut iter = input.char_indices().peekable();

        while let Some((idx, ch)) = iter.next() {
            if ch == ESCAPED_DOLLAR {
                result.push('$');
                continue;
            }

            if ch != '$' {
                result.push(ch);
                continue;
            }

            let Some((next_idx, next_ch)) = iter.peek().copied() else {
                result.push('$');
                continue;
            };

            if next_ch == '{' {
                iter.next(); // consume '{'
                let expr_start = next_idx + next_ch.len_utf8();
                let mut close_idx = None;

                for (pos, current) in iter.by_ref() {
                    if current == '}' {
                        close_idx = Some(pos);
                        break;
                    }
                }

                if let Some(end_idx) = close_idx {
                    let var_expr = &input[expr_start..end_idx];
                    // Parse `${NAME}` / `${NAME-word}` / `${NAME:-word}`: the name
                    // is the leading identifier run, then the modifier that follows
                    // it. Only the `-` and `:-` default-value operators are
                    // modelled; the colon form (`:-`) fires when the variable is
                    // unset *or* empty, the plain form (`-`) only when it is unset.
                    //
                    // Keying on the modifier right after the name (rather than on
                    // the first `-` anywhere) matters twice: a default word that
                    // itself contains `-`/`:-` (e.g. `${VAR-a:-b}`) is not mis-split,
                    // and any *other* BuildKit operator (`:+`, `+`, `:?`, `?`, `#`,
                    // `%`, `/`, ...) is left for the conservative unresolved path
                    // below instead of being mis-parsed into a wrong concrete value.
                    let name_len = var_expr
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(var_expr.len());
                    let rest = &var_expr[name_len..];
                    let (var_name, default, colon) = if let Some(def) = rest.strip_prefix(":-") {
                        (&var_expr[..name_len], Some(def), true)
                    } else if let Some(def) = rest.strip_prefix('-') {
                        (&var_expr[..name_len], Some(def), false)
                    } else {
                        // Bare `${NAME}` (rest empty) or an operator we do not model
                        // (rest begins with `:+`, `?`, ...). Keep the whole
                        // expression as the name so it misses lookup and drops
                        // unresolved rather than resolving to a mis-parsed value.
                        (var_expr, None, false)
                    };

                    if let Some((val, val_secret)) = self.lookup(var_name, global_scope) {
                        // The name is bound to a value dgossgen knows. When that
                        // value is the empty string the colon default (`:-`) fires,
                        // yielding the author-written fallback — this is the
                        // set-but-empty case (e.g. `ENV DIR=` then
                        // `${DIR:-/fallback}`). A plain `-` default and a bare
                        // reference keep the empty value, matching Docker, since `-`
                        // only fires when the name is *unset*.
                        match default {
                            Some(def) if colon && val.is_empty() => {
                                let resolved_def = self.resolve_checked_inner(def, global_scope);
                                result.push_str(&resolved_def.value);
                                unresolved |= resolved_def.unresolved;
                                secret |= resolved_def.secret;
                            }
                            _ => {
                                result.push_str(val);
                                secret |= val_secret;
                            }
                        }
                    } else if self.tainted.contains(var_name) {
                        // The name is *set* but to a value dgossgen cannot
                        // determine and that need not be empty: `ENV DIR=$MISSING`
                        // is `""` only when `MISSING` is absent, but
                        // `ENV DIR=/opt$MISSING` is `/opt...` and `ENV DIR=$JAVA_HOME`
                        // inherits a non-empty value from the base image the
                        // resolver cannot see. Because the value might be empty or
                        // non-empty, no expansion form — bare, `-` or `:-` — is
                        // safe, so every reference stays unresolved and is dropped
                        // conservatively downstream rather than risk a wrong
                        // assertion.
                        result.push_str(&input[idx..end_idx + 1]);
                        unresolved = true;
                    } else if let Some(def) = default {
                        // An entirely unset name: both `-` and `:-` fall through to
                        // the default. Resolve it recursively so nested `$OTHER`
                        // refs expand too.
                        let resolved_def = self.resolve_checked_inner(def, global_scope);
                        result.push_str(&resolved_def.value);
                        unresolved |= resolved_def.unresolved;
                        secret |= resolved_def.secret;
                    } else {
                        result.push_str(&input[idx..end_idx + 1]);
                        unresolved = true;
                    }
                } else {
                    // Unterminated `${...}`: preserve the tail literally and flag it as unresolved.
                    result.push_str(&input[idx..]);
                    unresolved = true;
                    break;
                }
                continue;
            }

            if next_ch.is_ascii_alphabetic() || next_ch == '_' {
                iter.next(); // consume first var-name char
                let name_start = next_idx;
                let mut name_end = name_start + next_ch.len_utf8();

                while let Some((pos, current)) = iter.peek().copied() {
                    if current.is_ascii_alphanumeric() || current == '_' {
                        name_end = pos + current.len_utf8();
                        iter.next();
                    } else {
                        break;
                    }
                }

                let var_name = &input[name_start..name_end];
                if let Some((val, val_secret)) = self.lookup(var_name, global_scope) {
                    result.push_str(val);
                    secret |= val_secret;
                } else {
                    result.push_str(&input[idx..name_end]);
                    unresolved = true;
                }
                continue;
            }

            result.push('$');
        }

        // Unresolved references are copied verbatim and may still carry the marker.
        if result.contains(ESCAPED_DOLLAR) {
            result = result.replace(ESCAPED_DOLLAR, "$");
        }

        Resolution {
            value: result,
            unresolved,
            secret,
        }
    }

    /// Check if a string contains unresolved variables.
    pub fn has_unresolved(&self, input: &str) -> bool {
        self.resolve_checked(input).unresolved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test shim: run [`super::process_word`] with the default `\` escape
    /// character. Escape-directive behavior is exercised by calling
    /// `super::process_word` with an explicit escape character instead.
    fn process_word(input: &str) -> String {
        super::process_word(input, '\\')
    }

    #[test]
    fn test_resolve_simple_var() {
        let mut resolver = VariableResolver::new();
        resolver.vars.insert("PORT".to_string(), "8080".to_string());
        assert_eq!(resolver.resolve("$PORT"), "8080");
        assert_eq!(resolver.resolve("${PORT}"), "8080");
    }

    #[test]
    fn test_resolve_default() {
        let resolver = VariableResolver::new();
        assert_eq!(resolver.resolve("${PORT:-3000}"), "3000");
    }

    #[test]
    fn test_resolve_unknown_kept() {
        let resolver = VariableResolver::new();
        assert_eq!(resolver.resolve("${UNKNOWN}"), "${UNKNOWN}");
        assert!(resolver.has_unresolved("${UNKNOWN}"));
    }

    #[test]
    fn test_resolve_mixed() {
        let mut resolver = VariableResolver::new();
        resolver.vars.insert("APP".to_string(), "myapp".to_string());
        assert_eq!(resolver.resolve("/opt/$APP/config"), "/opt/myapp/config");
    }

    #[test]
    fn test_resolve_unicode_input_without_panicking() {
        let mut resolver = VariableResolver::new();
        resolver
            .vars
            .insert("APP".to_string(), "servico".to_string());
        assert_eq!(resolver.resolve("π/$APP/ß"), "π/servico/ß");
    }

    #[test]
    fn test_resolve_escaped_dollar_marker_stays_literal() {
        // The marker must resolve to a literal `$` and must NOT expand, even when
        // a matching variable is defined.
        let mut resolver = VariableResolver::new();
        resolver
            .vars
            .insert("ROOT".to_string(), "/data".to_string());
        assert_eq!(resolver.resolve(&format!("{ESCAPED_DOLLAR}ROOT")), "$ROOT");
    }

    #[test]
    fn test_has_unresolved_ignores_literal_dollar_usage() {
        let resolver = VariableResolver::new();
        assert!(!resolver.has_unresolved("Price is $5.00"));
        assert!(!resolver.has_unresolved("echo $$"));
        assert!(!resolver.has_unresolved("status is $?"));
    }

    #[test]
    fn test_resolve_checked_default_with_defined_nested_var() {
        let mut resolver = VariableResolver::new();
        resolver.vars.insert("SUB".to_string(), "inner".to_string());
        // The default is resolved recursively, and the reference is satisfied.
        let resolved = resolver.resolve_checked("${MISSING:-/opt/$SUB}");
        assert_eq!(resolved.value, "/opt/inner");
        assert!(!resolved.unresolved);
    }

    #[test]
    fn test_resolve_checked_default_with_undefined_nested_var_is_unresolved() {
        let resolver = VariableResolver::new();
        // The default text's own unresolved reference flags the whole result unresolved.
        let resolved = resolver.resolve_checked("${MISSING:-/x$BAR}");
        assert_eq!(resolved.value, "/x$BAR");
        assert!(resolved.unresolved);
    }

    #[test]
    fn test_resolve_checked_unterminated_brace_is_unresolved() {
        let resolver = VariableResolver::new();
        let resolved = resolver.resolve_checked("/a/${UNTERM");
        assert_eq!(resolved.value, "/a/${UNTERM");
        assert!(resolved.unresolved);
    }

    #[test]
    fn test_process_word_strips_surrounding_quotes() {
        // Docker removes quotes around a word argument before using it.
        assert_eq!(process_word("\"/opt/x\""), "/opt/x");
        assert_eq!(process_word("'/opt/x'"), "/opt/x");
        // Mixed and adjacent quoted spans concatenate into a single word.
        assert_eq!(process_word("/opt\"/a\"'/b'"), "/opt/a/b");
    }

    #[test]
    fn test_process_word_single_quotes_are_fully_literal() {
        // Inside single quotes nothing expands and no escape is processed, so a
        // `$` and a `\$` both survive verbatim after resolution.
        let mut resolver = VariableResolver::new();
        resolver
            .vars
            .insert("HOME".to_string(), "/root".to_string());
        assert_eq!(
            resolver.resolve(&process_word("'/opt/$HOME'")),
            "/opt/$HOME"
        );
        assert_eq!(
            resolver.resolve(&process_word("'/opt/\\$HOME'")),
            "/opt/\\$HOME"
        );
        assert_eq!(
            resolver.resolve(&process_word("'/opt/${HOME}'")),
            "/opt/${HOME}"
        );
    }

    #[test]
    fn test_process_word_double_quotes_expand_and_honour_escapes() {
        let mut resolver = VariableResolver::new();
        resolver
            .vars
            .insert("HOME".to_string(), "/root".to_string());
        // A live reference inside double quotes expands.
        assert_eq!(
            resolver.resolve(&process_word("\"/opt/$HOME\"")),
            "/opt//root"
        );
        // `\$`, `\"` and `\\` are the only honoured escapes inside double quotes.
        assert_eq!(
            resolver.resolve(&process_word("\"/opt/\\$HOME\"")),
            "/opt/$HOME"
        );
        assert_eq!(process_word("\"a\\\"b\""), "a\"b");
        assert_eq!(process_word("\"a\\\\b\""), "a\\b");
        // Before any other character the backslash stays literal.
        assert_eq!(process_word("\"a\\db\""), "a\\db");
    }

    #[test]
    fn test_process_word_unquoted_backslash_escapes_next_char() {
        let mut resolver = VariableResolver::new();
        resolver.vars.insert("VAR".to_string(), "value".to_string());
        // `\$` stays literal; any other escaped char simply loses the backslash.
        assert_eq!(resolver.resolve(&process_word("/opt/\\$VAR")), "/opt/$VAR");
        assert_eq!(process_word("/a\\db"), "/adb");
        // `\\` is a literal backslash, so the reference after it stays live.
        assert_eq!(
            resolver.resolve(&process_word("/opt/\\\\$VAR")),
            "/opt/\\value"
        );
        // A trailing backslash with nothing to escape is dropped.
        assert_eq!(process_word("trailing\\"), "trailing");
    }

    #[test]
    fn test_process_word_escaped_dollar_flags_resolved() {
        let resolver = VariableResolver::new();
        // An escaped `$` is a literal, so a name that follows is not a reference
        // and the result is fully resolved.
        assert_eq!(
            resolver.resolve_checked(&process_word("/opt/\\$MISSING")),
            Resolution {
                value: "/opt/$MISSING".to_string(),
                unresolved: false,
                secret: false,
            }
        );
    }

    #[test]
    fn test_process_word_marker_never_leaks_from_verbatim_unresolved_text() {
        let mut resolver = VariableResolver::new();
        resolver.taint("T");
        let cases = [
            // The plain `-` default stays verbatim for a tainted var (it fires
            // only when the name is unset), so the escaped `$` marker must still
            // be rendered back to a literal `$` in the preserved text.
            ("${T-\\$x}", "${T-$x}"),
            ("${UNSET\\$}", "${UNSET$}"),
            ("/a/${UNTERM\\$x", "/a/${UNTERM$x"),
        ];
        for (input, expected) in cases {
            let resolved = resolver.resolve_checked(&process_word(input));
            assert!(resolved.unresolved, "{input}");
            assert_eq!(resolved.value, expected);
        }
    }

    #[test]
    fn test_process_word_backtick_escape_keeps_backslashes_literal() {
        // Under a `# escape=` ` directive the escape character is the backtick, so
        // a backslash is an ordinary literal — a Windows path survives intact
        // instead of being mangled (`C:\app` would become `C:app` with `\`).
        assert_eq!(super::process_word("C:\\app\\bin", '`'), "C:\\app\\bin");
        // The backtick now escapes: `` `$ `` is a literal `$` (marker), and
        // `` `x `` drops the backtick.
        let resolver = VariableResolver::new();
        assert_eq!(
            resolver.resolve_checked(&super::process_word("C:\\opt\\`$MISSING", '`')),
            Resolution {
                value: "C:\\opt\\$MISSING".to_string(),
                unresolved: false,
                secret: false,
            }
        );
        // A live `$VAR` still expands under backtick escape.
        let mut resolver = VariableResolver::new();
        resolver.vars.insert("V".to_string(), "x".to_string());
        assert_eq!(resolver.resolve(&super::process_word("a\\$V", '`')), "a\\x");
    }

    #[test]
    fn test_process_word_backtick_escape_in_double_quotes() {
        // Inside double quotes under a backtick escape, the backtick escapes `"`
        // and itself; the backslash stays literal.
        assert_eq!(super::process_word("\"C:\\app\"", '`'), "C:\\app");
        assert_eq!(super::process_word("\"a`\"b\"", '`'), "a\"b");
        assert_eq!(super::process_word("\"a``b\"", '`'), "a`b");
    }

    #[test]
    fn test_build_arg_not_in_scope_before_its_arg_declaration() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("DIR".to_string(), "child".to_string())], |_| false);
        let Resolution {
            value, unresolved, ..
        } = resolver.resolve_checked("/base/$DIR");
        assert_eq!(value, "/base/$DIR");
        assert!(unresolved);
        assert!(resolver.has_supplied_build_arg("DIR"));
    }

    #[test]
    fn test_build_arg_enters_scope_at_arg_declaration() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("DIR".to_string(), "child".to_string())], |_| false);
        resolver.declare_arg("DIR", None, false);
        assert_eq!(resolver.resolve("/base/$DIR"), "/base/child");
        assert!(resolver.is_locked("DIR"));
    }

    #[test]
    fn test_build_arg_overrides_default_at_declaration() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("DIR".to_string(), "child".to_string())], |_| false);
        resolver.declare_arg("DIR", Some("/fallback"), false);
        assert_eq!(resolver.resolve("$DIR"), "child");
    }

    #[test]
    fn test_global_build_arg_enters_scope_at_global_arg() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("TAG".to_string(), "3.18".to_string())], |_| false);
        resolver.load_global_args(
            &[ArgInstruction {
                name: "TAG".to_string(),
                default: Some("latest".to_string()),
            }],
            '\\',
        );
        // A global ARG resolves for a FROM line (global scope)...
        assert_eq!(resolver.resolve_image("alpine:$TAG").value, "alpine:3.18");
        // ...but not inside a stage body without a redeclaration.
        let stage = resolver.resolve_checked("alpine:$TAG");
        assert_eq!(stage.value, "alpine:$TAG");
        assert!(stage.unresolved);
    }

    #[test]
    fn test_global_arg_not_visible_in_stage_body_without_redeclaration() {
        let mut resolver = VariableResolver::new();
        resolver.load_global_args(
            &[ArgInstruction {
                name: "APP_DIR".to_string(),
                default: Some("/srv/app".to_string()),
            }],
            '\\',
        );
        // FROM scope sees it; stage-body scope does not.
        assert_eq!(resolver.resolve_image("$APP_DIR").value, "/srv/app");
        let stage = resolver.resolve_checked("$APP_DIR");
        assert_eq!(stage.value, "$APP_DIR");
        assert!(stage.unresolved);
    }

    #[test]
    fn test_bare_stage_arg_pulls_global_value_into_stage_scope() {
        let mut resolver = VariableResolver::new();
        resolver.load_global_args(
            &[ArgInstruction {
                name: "APP_DIR".to_string(),
                default: Some("/srv/app".to_string()),
            }],
            '\\',
        );
        resolver.declare_arg("APP_DIR", None, false);
        assert_eq!(resolver.resolve("$APP_DIR"), "/srv/app");
    }

    #[test]
    fn test_bare_stage_arg_prefers_global_over_parent_inherited() {
        // BuildKit: a bare `ARG NAME` takes the global value over a parent's.
        let mut resolver = VariableResolver::new();
        resolver.load_global_args(
            &[ArgInstruction {
                name: "V".to_string(),
                default: Some("global".to_string()),
            }],
            '\\',
        );
        // A parent stage bound its own value for V (inherited down the chain).
        resolver.declare_arg("V", Some("parent"), false);
        assert_eq!(resolver.resolve("$V"), "parent");
        // The child's bare redeclaration must override it with the global value.
        resolver.declare_arg("V", None, false);
        assert_eq!(resolver.resolve("$V"), "global");
    }

    #[test]
    fn test_bare_stage_arg_without_global_leaves_name_undefined() {
        // No global value and no supplied build arg: a bare `ARG NAME` binds nothing.
        let mut resolver = VariableResolver::new();
        resolver.declare_arg("NOPE", None, false);
        assert!(resolver.resolve_checked("$NOPE").unresolved);
    }

    #[test]
    fn test_defaulted_stage_arg_ignores_global_value() {
        // A stage `ARG NAME=default` uses its own default, not the global value.
        let mut resolver = VariableResolver::new();
        resolver.load_global_args(
            &[ArgInstruction {
                name: "V".to_string(),
                default: Some("global".to_string()),
            }],
            '\\',
        );
        resolver.declare_arg("V", Some("stage"), false);
        assert_eq!(resolver.resolve("$V"), "stage");
    }

    #[test]
    fn test_bare_stage_arg_carries_global_secret_flag() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("DB_PASSWORD".to_string(), "s3cr3t".to_string())], |k| {
            k.contains("PASSWORD")
        });
        resolver.load_global_args(
            &[ArgInstruction {
                name: "DB_PASSWORD".to_string(),
                default: None,
            }],
            '\\',
        );
        // Not yet visible in a stage body.
        assert!(resolver.resolve_checked("$DB_PASSWORD").unresolved);
        // A bare redeclaration pulls the global value in, keeping its secret taint.
        resolver.declare_arg("DB_PASSWORD", None, false);
        let resolved = resolver.resolve_checked("$DB_PASSWORD");
        assert_eq!(resolved.value, "s3cr3t");
        assert!(resolved.secret);
        assert!(!resolved.unresolved);
    }

    #[test]
    fn test_build_arg_without_declaration_never_resolves() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("TAG".to_string(), "3.18".to_string())], |_| false);
        resolver.load_global_args(&[], '\\');
        let Resolution {
            value, unresolved, ..
        } = resolver.resolve_checked("alpine:$TAG");
        assert_eq!(value, "alpine:$TAG");
        assert!(unresolved);
    }

    #[test]
    fn test_predefined_proxy_build_arg_in_scope_without_arg() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(
            &[("HTTPS_PROXY".to_string(), "http://proxy:8080".to_string())],
            |_| false,
        );
        let Resolution {
            value, unresolved, ..
        } = resolver.resolve_checked("$HTTPS_PROXY");
        assert_eq!(value, "http://proxy:8080");
        assert!(!unresolved);
        assert!(resolver.is_locked("HTTPS_PROXY"));
        assert!(!resolver.has_supplied_build_arg("HTTPS_PROXY"));
    }

    #[test]
    fn test_lowercase_predefined_proxy_build_arg_in_scope_without_arg() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("no_proxy".to_string(), "localhost".to_string())], |_| {
            false
        });
        assert_eq!(resolver.resolve("$no_proxy"), "localhost");
    }

    #[test]
    fn test_automatic_platform_build_arg_in_global_scope_only() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("TARGETARCH".to_string(), "arm64".to_string())], |_| {
            false
        });
        assert_eq!(
            resolver.resolve_image("alpine:$TARGETARCH").value,
            "alpine:arm64"
        );
        let Resolution {
            value, unresolved, ..
        } = resolver.resolve_checked("/opt/$TARGETARCH");
        assert_eq!(value, "/opt/$TARGETARCH");
        assert!(unresolved);
        assert!(!resolver.is_locked("TARGETARCH"));
        assert!(resolver.has_supplied_build_arg("TARGETARCH"));
    }

    #[test]
    fn test_global_scope_propagates_into_dash_default_expansion() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("TARGETARCH".to_string(), "arm64".to_string())], |_| {
            false
        });
        let Resolution {
            value, unresolved, ..
        } = resolver.resolve_checked_inner("${IMG:-alpine:$TARGETARCH}", true);
        assert_eq!(value, "alpine:arm64");
        assert!(!unresolved);
        assert_eq!(
            resolver.resolve_image("${IMG:-alpine:$TARGETARCH}").value,
            "alpine:arm64"
        );
        assert!(
            resolver
                .resolve_checked("${IMG:-alpine:$TARGETARCH}")
                .unresolved
        );
    }

    /// Kept independent of the production list so a dropped or misspelled entry fails.
    const EXPECTED_PROXY_ARGS: &[&str] = &[
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "NO_PROXY",
        "no_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];

    const EXPECTED_PLATFORM_ARGS: &[&str] = &[
        "TARGETPLATFORM",
        "TARGETOS",
        "TARGETARCH",
        "TARGETVARIANT",
        "BUILDPLATFORM",
        "BUILDOS",
        "BUILDARCH",
        "BUILDVARIANT",
    ];

    fn sorted(names: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        v.sort();
        v
    }

    #[test]
    fn test_every_proxy_build_arg_resolves_immediately_anywhere() {
        assert_eq!(
            sorted(PROXY_BUILD_ARGS),
            sorted(EXPECTED_PROXY_ARGS),
            "PROXY_BUILD_ARGS drifted from the expected set"
        );
        for name in EXPECTED_PROXY_ARGS {
            let mut resolver = VariableResolver::new();
            resolver.load_build_args(&[((*name).to_string(), "PVAL".to_string())], |_| false);
            assert_eq!(
                resolver.resolve(&format!("/p/${name}/x")),
                "/p/PVAL/x",
                "proxy arg {name} should resolve in stage-body scope"
            );
            assert!(
                resolver.is_locked(name),
                "proxy arg {name} should be locked"
            );
        }
    }

    #[test]
    fn test_every_platform_build_arg_is_global_scope_only() {
        assert_eq!(
            sorted(PLATFORM_BUILD_ARGS),
            sorted(EXPECTED_PLATFORM_ARGS),
            "PLATFORM_BUILD_ARGS drifted from the expected set"
        );
        for name in EXPECTED_PLATFORM_ARGS {
            let mut resolver = VariableResolver::new();
            resolver.load_build_args(&[((*name).to_string(), "VAL".to_string())], |_| false);
            assert_eq!(
                resolver.resolve_image(&format!("img:${name}")).value,
                "img:VAL",
                "platform arg {name} should resolve for a FROM image"
            );
            let Resolution {
                value, unresolved, ..
            } = resolver.resolve_checked(&format!("/p/${name}/x"));
            assert_eq!(
                value,
                format!("/p/${name}/x"),
                "platform arg {name} must not resolve in stage-body scope without an ARG"
            );
            assert!(
                unresolved,
                "platform arg {name} should be unresolved in stage-body scope"
            );
            assert!(
                !resolver.is_locked(name),
                "platform arg {name} should stay deferred (unlocked) without an ARG"
            );
        }
    }

    #[test]
    fn test_automatic_platform_build_arg_enters_stage_scope_at_arg() {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(&[("TARGETARCH".to_string(), "arm64".to_string())], |_| {
            false
        });
        resolver.declare_arg("TARGETARCH", None, false);
        assert_eq!(resolver.resolve("/opt/$TARGETARCH"), "/opt/arm64");
        assert!(resolver.is_locked("TARGETARCH"));
    }

    #[test]
    fn test_tainted_var_all_forms_stay_unresolved() {
        let mut resolver = VariableResolver::new();
        resolver.taint("DIR");
        // A tainted variable is set but to a value dgossgen cannot determine, and
        // that value need not be empty (e.g. `ENV DIR=/opt$MISSING` or an inherited
        // base-image `$JAVA_HOME`). So no expansion form is safe: bare, `-` and
        // `:-` all stay unresolved and are dropped conservatively downstream.
        assert!(resolver.resolve_checked("$DIR").unresolved);
        assert!(resolver.resolve_checked("/srv/${DIR}").unresolved);
        assert!(resolver.resolve_checked("/srv/${DIR-fallback}").unresolved);
        assert!(resolver.resolve_checked("/srv/${DIR:-fallback}").unresolved);
        // A later resolvable binding clears the taint and wins over either default
        // form (lookup precedes the default check regardless of operator).
        resolver.set_var("DIR", "real", false);
        assert_eq!(resolver.resolve("/srv/${DIR:-fallback}"), "/srv/real");
        assert_eq!(resolver.resolve("/srv/${DIR-fallback}"), "/srv/real");
    }

    #[test]
    fn test_known_empty_var_colon_default_renders_escaped_dollar_marker() {
        // The resolved-default path runs the default through resolve_checked_inner,
        // a different marker-rendering mechanism than the verbatim copy. An escaped
        // `$` in the fallback must still surface as a literal `$`, never the
        // internal ESCAPED_DOLLAR marker.
        let mut resolver = VariableResolver::new();
        resolver.set_var("DIR", "", false);
        let resolved = resolver.resolve_checked(&process_word("${DIR:-\\$x}"));
        assert_eq!(resolved.value, "$x");
        assert!(!resolved.value.contains(super::ESCAPED_DOLLAR));
        assert!(!resolved.unresolved);
    }

    #[test]
    fn test_default_word_containing_colon_dash_is_not_mis_split() {
        // The modifier is read right after the name, so `${VAR-a:-b}` is a plain
        // `-` default whose word is `a:-b` — the inner `:-` must not be treated as
        // the operator. For an unset VAR the whole word is the result.
        let resolver = VariableResolver::new();
        assert_eq!(resolver.resolve("${VAR-a:-b}"), "a:-b");
        // And the colon form is still recognised when the `-` follows a `:`.
        assert_eq!(resolver.resolve("${VAR:-a-b}"), "a-b");
    }

    #[test]
    fn test_unmodelled_operators_stay_unresolved() {
        // Only `-`/`:-` are modelled. Other BuildKit operators (`:+`, `+`, `:?`,
        // `?`, ...) must not be mis-parsed into a concrete value — especially when
        // their operand contains a `-` — or they would emit a wrong assertion.
        // They stay unresolved (dropped conservatively) whether or not the name is
        // bound.
        let mut resolver = VariableResolver::new();
        resolver.set_var("VAR", "x", false);
        for input in [
            "/srv/${VAR:+a-b}",
            "/srv/${VAR+a-b}",
            "/srv/${VAR:?err-msg}",
            "/srv/${VAR:+plain}",
            "/srv/${UNSET:+a-b}",
            "/srv/${DEBUG:+--verbose-mode}",
        ] {
            let resolved = resolver.resolve_checked(input);
            assert!(resolved.unresolved, "{input} should stay unresolved");
            assert_eq!(resolved.value, input, "{input} should be left verbatim");
        }
    }

    #[test]
    fn test_known_empty_var_colon_default_applies_but_dash_keeps_empty() {
        let mut resolver = VariableResolver::new();
        // A variable *known* to be the empty string (e.g. `ENV DIR=`). The colon
        // default (`:-`) fires on an empty value, while the plain `-` default and a
        // bare reference keep the empty value — exactly Docker's expansion rules.
        resolver.set_var("DIR", "", false);
        let colon = resolver.resolve_checked("/srv/${DIR:-fallback}");
        assert_eq!(colon.value, "/srv/fallback");
        assert!(!colon.unresolved);

        let dash = resolver.resolve_checked("/srv/${DIR-fallback}");
        assert_eq!(dash.value, "/srv/");
        assert!(!dash.unresolved);

        let bare = resolver.resolve_checked("/srv/${DIR}");
        assert_eq!(bare.value, "/srv/");
        assert!(!bare.unresolved);

        // An empty colon default on an empty value is the empty string, not unresolved.
        let empty_default = resolver.resolve_checked("/srv/${DIR:-}");
        assert_eq!(empty_default.value, "/srv/");
        assert!(!empty_default.unresolved);

        // A non-empty binding ignores both default forms.
        resolver.set_var("DIR", "real", false);
        assert_eq!(resolver.resolve("/srv/${DIR:-fallback}"), "/srv/real");
    }

    #[test]
    fn test_known_empty_var_colon_default_expands_nested_and_propagates() {
        let mut resolver = resolver_with_secret_build_arg();
        resolver.set_var("DIR", "", false);
        resolver.set_var("BASE", "/opt", false);
        // The colon default is resolved recursively, so a nested `$BASE` expands.
        assert_eq!(resolver.resolve("${DIR:-$BASE/app}"), "/opt/app");
        // An unresolvable nested reference keeps the whole expansion unresolved.
        assert!(resolver.resolve_checked("${DIR:-$MISSING}").unresolved);
        // A secret nested reference taints the expansion as secret.
        let secret = resolver.resolve_checked("${DIR:-$DB_PASSWORD}");
        assert!(secret.secret);
        assert!(!secret.unresolved);
    }

    #[test]
    fn test_unset_var_both_default_forms_apply() {
        // A name that was never set at all (neither bound nor tainted): both `-`
        // and `:-` fall through to the default, matching Docker's treatment of an
        // unset variable. This guards against the other branches leaking here.
        let resolver = VariableResolver::new();
        assert_eq!(resolver.resolve("${NOPE:-fallback}"), "fallback");
        assert_eq!(resolver.resolve("${NOPE-fallback}"), "fallback");
    }

    fn resolver_with_secret_build_arg() -> VariableResolver {
        let mut resolver = VariableResolver::new();
        resolver.load_build_args(
            &[
                ("DB_PASSWORD".to_string(), "s3cr3t".to_string()),
                ("APP_PORT".to_string(), "8080".to_string()),
            ],
            |k| k.contains("PASSWORD"),
        );
        resolver.declare_arg("DB_PASSWORD", None, false);
        resolver.declare_arg("APP_PORT", None, false);
        resolver
    }

    #[test]
    fn test_secret_build_arg_reference_is_flagged_secret() {
        let resolver = resolver_with_secret_build_arg();
        for input in [
            "$DB_PASSWORD",
            "/srv/${DB_PASSWORD}",
            "${NOPE:-$DB_PASSWORD}",
        ] {
            let resolved = resolver.resolve_checked(input);
            assert!(resolved.secret, "{input} should be secret-derived");
            assert!(!resolved.unresolved);
        }
        assert!(!resolver.resolve_checked("$APP_PORT").secret);
        assert!(!resolver.resolve_checked("/literal").secret);
    }

    #[test]
    fn test_secret_taint_propagates_through_bindings_and_clears_on_literal_rebind() {
        let mut resolver = resolver_with_secret_build_arg();
        let dsn = resolver.resolve_checked("/srv/$DB_PASSWORD");
        resolver.set_var("DSN", &dsn.value, dsn.secret);
        let alias = resolver.resolve_checked("$DSN");
        resolver.declare_arg("ALIAS", Some(&alias.value), alias.secret);
        assert!(resolver.resolve_checked("$ALIAS").secret);

        resolver.set_var("DB_PASSWORD", "/literal", false);
        assert!(!resolver.resolve_checked("$DB_PASSWORD").secret);
        assert!(resolver.resolve_checked("$DSN").secret);
    }

    #[test]
    fn test_locked_secret_build_arg_keeps_taint_over_arg_default() {
        let mut resolver = resolver_with_secret_build_arg();
        resolver.declare_arg("DB_PASSWORD", Some("dockerfile-default"), false);
        let resolved = resolver.resolve_checked("$DB_PASSWORD");
        assert_eq!(resolved.value, "s3cr3t");
        assert!(resolved.secret);
    }

    #[test]
    fn test_unset_clears_secret_taint() {
        let mut resolver = resolver_with_secret_build_arg();
        resolver.declare_arg("DERIVED", Some("/srv/s3cr3t"), true);
        resolver.unset("DERIVED");
        let resolved = resolver.resolve_checked("${DERIVED:-/fallback}");
        assert_eq!(resolved.value, "/fallback");
        assert!(!resolved.secret);
    }

    #[test]
    fn test_global_arg_redeclared_unresolvable_clears_secret_taint() {
        let mut resolver = resolver_with_secret_build_arg();
        resolver.load_global_args(
            &[
                ArgInstruction {
                    name: "G".to_string(),
                    default: Some("/srv/$DB_PASSWORD".to_string()),
                },
                ArgInstruction {
                    name: "G".to_string(),
                    default: Some("$UNDEFINED".to_string()),
                },
            ],
            '\\',
        );
        let resolved = resolver.resolve_checked("${G:-/fallback}");
        assert_eq!(resolved.value, "/fallback");
        assert!(!resolved.secret);
    }

    #[test]
    fn test_secret_build_arg_stays_secret_when_bound_at_its_declaration() {
        let secret_args = [
            ("DB_PASSWORD".to_string(), "s3cr3t".to_string()),
            ("TARGETARCH".to_string(), "arm64".to_string()),
        ];
        let is_secret = |k: &str| k == "DB_PASSWORD" || k == "TARGETARCH";

        let mut stage = VariableResolver::new();
        stage.load_build_args(&secret_args, is_secret);
        stage.declare_arg("DB_PASSWORD", Some("/default"), false);
        assert!(stage.resolve_checked("/srv/$DB_PASSWORD").secret);

        let mut global = VariableResolver::new();
        global.load_build_args(&secret_args, is_secret);
        global.load_global_args(
            &[ArgInstruction {
                name: "DB_PASSWORD".to_string(),
                default: None,
            }],
            '\\',
        );
        global.declare_arg("DB_PASSWORD", None, false);
        assert!(global.resolve_checked("$DB_PASSWORD").secret);
        assert!(global.resolve_image("alpine:$TARGETARCH").secret);
    }
}
