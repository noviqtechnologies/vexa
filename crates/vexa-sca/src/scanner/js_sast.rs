#![forbid(unsafe_code)]

use crate::scanner::sast::{sanitize_sink_signature, CodeFinding};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, CallExpression, Expression, JSXAttribute,
    JSXAttributeName, JSXAttributeValue, LogicalExpression, LogicalOperator, MemberExpression,
    NewExpression, ObjectPropertyKind, PropertyKey,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use std::collections::HashSet;

/// Result of AST-based SAST scanning for a single JS/TS file.
pub struct JsAstSastResult {
    pub findings: Vec<CodeFinding>,
    pub parse_failed: bool,
    pub parse_error: Option<String>,
}

/// Scans a JavaScript or TypeScript source string using the OXC AST parser.
/// Provides semantic, AST-level sink identification and intra-procedural taint verification.
pub fn scan_js_ts_ast(rel_path: &str, source: &str, source_type: SourceType) -> JsAstSastResult {
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, source, source_type)
        .with_options(ParseOptions {
            parse_regular_expression: false,
            ..ParseOptions::default()
        })
        .parse();

    let parse_failed = !ret.diagnostics.is_empty();
    let parse_error = ret.diagnostics.first().map(|d| format!("{:?}", d));

    let mut visitor = JsSastVisitor {
        rel_path,
        source,
        findings: Vec::new(),
        reported_lines: HashSet::new(),
    };

    walk::walk_program(&mut visitor, &ret.program);

    JsAstSastResult {
        findings: visitor.findings,
        parse_failed,
        parse_error,
    }
}

struct JsSastVisitor<'a> {
    rel_path: &'a str,
    source: &'a str,
    findings: Vec<CodeFinding>,
    reported_lines: HashSet<(String, usize)>,
}

impl<'a, 'b> Visit<'b> for JsSastVisitor<'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'b>) {
        self.check_call_expression(call);
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, new_expr: &NewExpression<'b>) {
        self.check_new_expression(new_expr);
        walk::walk_new_expression(self, new_expr);
    }

    fn visit_member_expression(&mut self, mem: &MemberExpression<'b>) {
        self.check_member_expression(mem);
        walk::walk_member_expression(self, mem);
    }

    fn visit_jsx_attribute(&mut self, attr: &JSXAttribute<'b>) {
        self.check_jsx_attribute(attr);
        walk::walk_jsx_attribute(self, attr);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'b>) {
        self.check_assignment_expression(assign);
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_logical_expression(&mut self, logical: &LogicalExpression<'b>) {
        self.check_logical_expression(logical);
        walk::walk_logical_expression(self, logical);
    }
}

impl<'a> JsSastVisitor<'a> {
    fn check_call_expression<'b>(&mut self, call: &CallExpression<'b>) {
        // 1. VEXA-SAST-001: OS Command Injection (child_process.exec, execSync, shelljs.exec)
        if let Some((callee_name, is_spawn)) = self.resolve_exec_or_spawn_callee(&call.callee) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            if is_spawn {
                // Check if spawn has shell: true option
                if call.arguments.len() >= 3 {
                    if let Some(opt_arg) = call.arguments.get(2) {
                        if let Some(expr) = opt_arg.as_expression() {
                            if self.has_shell_true_option(expr) {
                                self.add_finding(
                                    "VEXA-SAST-001",
                                    "CRITICAL",
                                    "OS Command Injection",
                                    Some("CWE-78"),
                                    line,
                                    "child_process.spawn(..., {shell: true})",
                                    "Avoid invoking shells in spawn(); use execFile() or spawn() with argument arrays.",
                                );
                            }
                        }
                    }
                }
            } else {
                // It is an exec / execSync call
                if let Some(first_arg) = call.arguments.first() {
                    if let Some(expr) = first_arg.as_expression() {
                        if self.is_dynamic_or_concatenated(expr) {
                            let sink_label = format!("{}(...)", callee_name);
                            self.add_finding(
                                "VEXA-SAST-001",
                                "CRITICAL",
                                "OS Command Injection",
                                Some("CWE-78"),
                                line,
                                &sink_label,
                                "Use child_process.execFile() or spawn() with an argument array instead of invoking a shell.",
                            );
                        }
                    }
                }
            }
        }

        // 2. VEXA-SAST-002: Dynamic Code Evaluation (eval, vm.runInContext, etc.)
        if let Some(eval_sink) = self.resolve_eval_callee(&call.callee) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            if let Some(first_arg) = call.arguments.first() {
                if let Some(expr) = first_arg.as_expression() {
                    if self.is_dynamic_or_concatenated(expr) {
                        self.add_finding(
                            "VEXA-SAST-002",
                            "HIGH",
                            "Arbitrary Code Execution via Dynamic Evaluation",
                            Some("CWE-94"),
                            line,
                            &eval_sink,
                            "Eliminate dynamic eval() and vm execution; use structured JSON parsing or safe dispatch tables.",
                        );
                    }
                }
            }
        }

        // 3. VEXA-SAST-003: Insecure Deserialization (serialize.unserialize)
        if let Some(deser_sink) = self.resolve_deserialization_callee(&call.callee) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            self.add_finding(
                "VEXA-SAST-003",
                "CRITICAL",
                "Insecure Deserialization of Untrusted Data",
                Some("CWE-502"),
                line,
                &deser_sink,
                "Replace node-serialize/serialize-javascript with JSON.parse() or a schema-validated deserializer.",
            );
        }

        // 4. VEXA-SAST-004: SQL Injection via String Interpolation / Concatenation
        if let Some(sql_sink) = self.resolve_sql_query_callee(call) {
            if let Some(first_arg) = call.arguments.first() {
                if let Some(expr) = first_arg.as_expression() {
                    if self.is_dynamic_or_concatenated(expr) {
                        let (line, _) = span_to_line(call.span.start as usize, self.source);
                        self.add_finding(
                            "VEXA-SAST-004",
                            "CRITICAL",
                            "SQL Injection via Unparameterized Query",
                            Some("CWE-89"),
                            line,
                            &sql_sink,
                            "Use parameterized queries (e.g. $1, ? placeholders) instead of string concatenation or template interpolation.",
                        );
                    }
                }
            }
        }

        // 5. VEXA-SAST-005: Cross-Site Scripting (XSS) via document.write / res.send HTML
        if let Some(xss_sink) = self.resolve_xss_call_callee(call) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            self.add_finding(
                "VEXA-SAST-005",
                "HIGH",
                "Cross-Site Scripting (XSS) via Raw DOM/HTML Injection",
                Some("CWE-79"),
                line,
                &xss_sink,
                "Escape user input or sanitize HTML with DOMPurify before rendering.",
            );
        }

        // 6. VEXA-SAST-006: Path Traversal / Arbitrary File Access (CWE-22)
        if let Some(fs_sink) = self.resolve_path_traversal_callee(call) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            self.add_finding(
                "VEXA-SAST-006",
                "CRITICAL",
                "Path Traversal / Arbitrary File Access",
                Some("CWE-22"),
                line,
                &fs_sink,
                "Validate and sanitize paths using path.resolve() against a safe base directory and disallow directory traversal ('..').",
            );
        }

        // 7. VEXA-SAST-007: Weak Cryptographic Hash (MD5 / SHA-1)
        if let Some(crypto_sink) = self.resolve_weak_crypto_callee(call) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            self.add_finding(
                "VEXA-SAST-007",
                "MEDIUM",
                "Use of Broken or Risky Cryptographic Hash (MD5/SHA-1)",
                Some("CWE-327"),
                line,
                &crypto_sink,
                "Use SHA-256 or SHA-512 instead of MD5 or SHA-1 for security-sensitive hashing.",
            );
        }

        // 8. VEXA-SAST-009: Server-Side Request Forgery (SSRF) (CWE-918)
        if let Some(ssrf_sink) = self.resolve_ssrf_callee(call) {
            let (line, _) = span_to_line(call.span.start as usize, self.source);
            self.add_finding(
                "VEXA-SAST-009",
                "HIGH",
                "Server-Side Request Forgery (SSRF) via Untrusted URL",
                Some("CWE-918"),
                line,
                &ssrf_sink,
                "Validate target URLs against a strict domain allowlist and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
            );
        }
    }

    fn check_new_expression<'b>(&mut self, new_expr: &NewExpression<'b>) {
        if let Expression::Identifier(id) = &new_expr.callee {
            if id.name == "Function" {
                // In `new Function(arg1, arg2, ..., body)`, the last argument is the executable body.
                if let Some(body_arg) = new_expr.arguments.last() {
                    if let Some(expr) = body_arg.as_expression() {
                        if self.is_dynamic_or_concatenated(expr) {
                            let (line, _) = span_to_line(new_expr.span.start as usize, self.source);
                            self.add_finding(
                                "VEXA-SAST-002",
                                "HIGH",
                                "Arbitrary Code Execution via Dynamic Evaluation",
                                Some("CWE-94"),
                                line,
                                "new Function(...)",
                                "Eliminate dynamic Function constructor calls; use static functions.",
                            );
                        }
                    }
                }
            }
        }
    }

    fn check_member_expression<'b>(&mut self, mem: &MemberExpression<'b>) {
        // Check for rejectUnauthorized: false in object assignments
        if let MemberExpression::StaticMemberExpression(s) = mem {
            if s.property.name == "rejectUnauthorized" {
                let (line, _) = span_to_line(s.span.start as usize, self.source);
                let snippet = line_snippet(self.source, line);
                if snippet.contains("false") || snippet.contains("0") {
                    self.add_finding(
                        "VEXA-SAST-008",
                        "HIGH",
                        "Improper TLS Certificate Validation (rejectUnauthorized: false)",
                        Some("CWE-295"),
                        line,
                        "rejectUnauthorized: false",
                        "Enable TLS certificate validation by setting rejectUnauthorized: true.",
                    );
                }
            }
        }
    }

    fn resolve_exec_or_spawn_callee<'b>(&self, callee: &Expression<'b>) -> Option<(String, bool)> {
        // Direct identifier: `exec(...)`, `execSync(...)`
        if let Expression::Identifier(id) = callee {
            let name = id.name.as_str();
            if name == "exec" || name == "execSync" {
                return Some((name.to_string(), false));
            }
            if name == "spawn" || name == "spawnSync" {
                return Some((name.to_string(), true));
            }
        }

        // Member expressions: `cp.exec`, `child_process.exec`, `shelljs.exec` (never match `regex.exec(str)`)
        if let Some(mem) = callee.as_member_expression() {
            if let Some(prop_name) = member_prop_name(mem) {
                let obj = mem.object();
                if matches!(obj, Expression::RegExpLiteral(_)) {
                    return None;
                }
                if prop_name == "exec" {
                    // Require a process/shell receiver for `.exec(...)` to avoid false positives on RegExp.prototype.exec
                    let is_proc_receiver = match obj {
                        Expression::Identifier(id) => {
                            let lower = id.name.to_ascii_lowercase();
                            matches!(
                                lower.as_str(),
                                "cp" | "child_process"
                                    | "childprocess"
                                    | "proc"
                                    | "shell"
                                    | "shelljs"
                                    | "sh"
                                    | "execa"
                            )
                        }
                        _ => false,
                    };
                    if !is_proc_receiver {
                        return None;
                    }
                    return Some(("child_process.exec".to_string(), false));
                }
                if prop_name == "execSync" {
                    return Some((format!("child_process.{}", prop_name), false));
                }
                if prop_name == "spawn" || prop_name == "spawnSync" {
                    return Some((format!("child_process.{}", prop_name), true));
                }
            }
        }

        None
    }

    fn resolve_eval_callee<'b>(&self, callee: &Expression<'b>) -> Option<String> {
        if let Expression::Identifier(id) = callee {
            if id.name == "eval" {
                return Some("eval(...)".to_string());
            }
        }
        if let Some(mem) = callee.as_member_expression() {
            if let Some(prop_name) = member_prop_name(mem) {
                if prop_name == "runInContext"
                    || prop_name == "runInNewContext"
                    || prop_name == "runInThisContext"
                {
                    return Some(format!("vm.{}(...)", prop_name));
                }
            }
        }
        None
    }

    fn resolve_deserialization_callee<'b>(&self, callee: &Expression<'b>) -> Option<String> {
        if let Some(mem) = callee.as_member_expression() {
            if let Some(prop) = member_prop_name(mem) {
                if prop == "unserialize" {
                    return Some("serialize.unserialize(...)".to_string());
                }
            }
        }
        None
    }

    fn check_jsx_attribute<'b>(&mut self, attr: &JSXAttribute<'b>) {
        let JSXAttributeName::Identifier(id) = &attr.name else {
            return;
        };
        if id.name != "dangerouslySetInnerHTML" {
            return;
        }
        let Some(JSXAttributeValue::ExpressionContainer(container)) = &attr.value else {
            return;
        };
        let Some(expr) = container.expression.as_expression() else {
            return;
        };
        // Inspect `{ __html: <value> }` and suppress static literals or DOMPurify/sanitize calls
        let html_val = match expr {
            Expression::ObjectExpression(obj) => obj.properties.iter().find_map(|prop| {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(k) => Some(k.name.as_str()),
                        PropertyKey::StringLiteral(s) => s.value.as_str(),
                        _ => None,
                    };
                    if key == Some("__html") {
                        return Some(&p.value);
                    }
                }
                None
            }),
            other => Some(other),
        };
        if let Some(val) = html_val {
            if !self.is_dynamic_or_concatenated(val) || self.is_sanitized_html_expr(val) {
                return;
            }
        }
        let (line, _) = span_to_line(attr.span.start as usize, self.source);
        self.add_finding(
            "VEXA-SAST-005",
            "HIGH",
            "Cross-Site Scripting (XSS) via Raw DOM/HTML Injection",
            Some("CWE-79"),
            line,
            "dangerouslySetInnerHTML={{ __html: ... }}",
            "Sanitize HTML with DOMPurify before rendering or use standard React text nodes.",
        );
    }

    fn check_assignment_expression<'b>(&mut self, assign: &AssignmentExpression<'b>) {
        let is_inner_html = match &assign.left {
            AssignmentTarget::StaticMemberExpression(s) => s.property.name == "innerHTML",
            _ => false,
        };
        if !is_inner_html {
            return;
        }
        if !self.is_dynamic_or_concatenated(&assign.right)
            || self.is_sanitized_html_expr(&assign.right)
        {
            return;
        }
        let (line, _) = span_to_line(assign.span.start as usize, self.source);
        self.add_finding(
            "VEXA-SAST-005",
            "HIGH",
            "Cross-Site Scripting (XSS) via Raw DOM/HTML Injection",
            Some("CWE-79"),
            line,
            "element.innerHTML = ...",
            "Use element.textContent instead of innerHTML when rendering untrusted input, or sanitize with DOMPurify.",
        );
    }

    fn check_logical_expression<'b>(&mut self, logical: &LogicalExpression<'b>) {
        if !matches!(
            logical.operator,
            LogicalOperator::Or | LogicalOperator::Coalesce
        ) {
            return;
        }
        let Some(env_var) = self.extract_process_env_secret_name(&logical.left) else {
            return;
        };
        if let Expression::StringLiteral(lit) = &logical.right {
            if lit.value.as_str().is_some_and(|s| !s.trim().is_empty()) {
                let (line, _) = span_to_line(logical.span.start as usize, self.source);
                let sink = format!("process.env.{env_var} || \"<hardcoded>\"");
                self.add_finding(
                    "VEXA-SAST-012",
                    "MEDIUM",
                    "Use of Hard-coded Cryptographic/Signing Fallback Secret",
                    Some("CWE-321"),
                    line,
                    &sink,
                    "Require a deployment-provided secret via environment/secret manager and fail startup if missing instead of falling back to a hardcoded literal.",
                );
            }
        }
    }

    fn extract_process_env_secret_name<'b>(&self, expr: &Expression<'b>) -> Option<&'b str> {
        let Expression::StaticMemberExpression(outer) = expr else {
            return None;
        };
        let Expression::StaticMemberExpression(inner) = &outer.object else {
            return None;
        };
        let Expression::Identifier(proc_id) = &inner.object else {
            return None;
        };
        if proc_id.name != "process" || inner.property.name != "env" {
            return None;
        }
        let name = outer.property.name.as_str();
        if is_sensitive_secret_env_name(name) {
            Some(name)
        } else {
            None
        }
    }

    fn is_sanitized_html_expr<'b>(&self, expr: &Expression<'b>) -> bool {
        match expr {
            Expression::CallExpression(call) => {
                if let Some(mem) = call.callee.as_member_expression() {
                    if let Some(prop) = member_prop_name(mem) {
                        let lower = prop.to_ascii_lowercase();
                        if lower.contains("sanitize") || lower == "escapehtml" {
                            return true;
                        }
                    }
                }
                if let Expression::Identifier(id) = &call.callee {
                    let lower = id.name.to_ascii_lowercase();
                    if lower.contains("sanitize") || lower == "escapehtml" {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn resolve_sql_query_callee<'b>(&self, call: &CallExpression<'b>) -> Option<String> {
        if let Some(mem) = call.callee.as_member_expression() {
            if let Some(prop) = member_prop_name(mem) {
                if prop == "$queryRawUnsafe" || prop == "rawQuery" || prop == "executeQuery" {
                    return Some(format!(".{prop}(...)"));
                }
                if prop == "query" || prop == "raw" {
                    let is_db_receiver = match mem.object() {
                        Expression::Identifier(id) => {
                            let lower = id.name.to_ascii_lowercase();
                            matches!(
                                lower.as_str(),
                                "db" | "pool"
                                    | "conn"
                                    | "connection"
                                    | "client"
                                    | "knex"
                                    | "sequelize"
                                    | "prisma"
                                    | "tx"
                                    | "trx"
                                    | "sql"
                                    | "mysql"
                                    | "pg"
                                    | "sqlite"
                                    | "database"
                            )
                        }
                        Expression::StaticMemberExpression(s) => {
                            let lower = s.property.name.to_ascii_lowercase();
                            matches!(
                                lower.as_str(),
                                "db" | "pool" | "conn" | "connection" | "client" | "sql"
                            )
                        }
                        _ => false,
                    };
                    let has_sql_arg = call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|e| self.expr_contains_sql_keyword(e));
                    if is_db_receiver || has_sql_arg {
                        return Some(format!(".{prop}(...)"));
                    }
                }
            }
        }
        None
    }

    fn expr_contains_sql_keyword<'b>(&self, expr: &Expression<'b>) -> bool {
        let check_str = |s: &str| {
            let lower = s.to_ascii_lowercase();
            (lower.contains("select ") && lower.contains(" from "))
                || lower.contains("insert into ")
                || (lower.contains("update ") && lower.contains(" set "))
                || lower.contains("delete from ")
        };
        match expr {
            Expression::StringLiteral(s) => s.value.as_str().is_some_and(check_str),
            Expression::TemplateLiteral(t) => t
                .quasis
                .iter()
                .map(|q| q.value.raw.as_str())
                .collect::<Vec<_>>()
                .join(" ")
                .as_str()
                .pipe_sql_check(),
            Expression::BinaryExpression(b) => {
                self.expr_contains_sql_keyword(&b.left) || self.expr_contains_sql_keyword(&b.right)
            }
            _ => false,
        }
    }

    fn resolve_xss_call_callee<'b>(&self, call: &CallExpression<'b>) -> Option<String> {
        let mem = call.callee.as_member_expression()?;
        let prop = member_prop_name(mem)?;
        if prop == "write" || prop == "writeln" {
            if let Expression::Identifier(id) = mem.object() {
                if id.name == "document" {
                    let arg = call.arguments.first()?.as_expression()?;
                    if self.is_dynamic_or_concatenated(arg) && !self.is_sanitized_html_expr(arg) {
                        return Some("document.write(...)".to_string());
                    }
                }
            }
        }
        if prop == "send" || prop == "write" {
            let is_res = match mem.object() {
                Expression::Identifier(id) => {
                    let lower = id.name.to_ascii_lowercase();
                    matches!(lower.as_str(), "res" | "response" | "reply")
                }
                _ => false,
            };
            if is_res {
                let arg = call.arguments.first()?.as_expression()?;
                if self.is_dynamic_or_concatenated(arg)
                    && self.expr_contains_html_tag(arg)
                    && !self.is_sanitized_html_expr(arg)
                {
                    return Some("res.send(<html> + input)".to_string());
                }
            }
        }
        None
    }

    fn expr_contains_html_tag<'b>(&self, expr: &Expression<'b>) -> bool {
        match expr {
            Expression::StringLiteral(s) => s.value.as_str().is_some_and(|v| v.contains('<')),
            Expression::TemplateLiteral(t) => {
                t.quasis.iter().any(|q| q.value.raw.as_str().contains('<'))
            }
            Expression::BinaryExpression(b) => {
                self.expr_contains_html_tag(&b.left) || self.expr_contains_html_tag(&b.right)
            }
            _ => false,
        }
    }

    fn resolve_path_traversal_callee<'b>(&self, call: &CallExpression<'b>) -> Option<String> {
        let mem = call.callee.as_member_expression()?;
        let prop = member_prop_name(mem)?;
        let lower_prop = prop.to_ascii_lowercase();
        let is_fs_sink = matches!(
            lower_prop.as_str(),
            "readfile"
                | "readfilesync"
                | "createreadstream"
                | "writefile"
                | "writefilesync"
                | "sendfile"
                | "download"
        );
        if !is_fs_sink {
            return None;
        }
        let arg = call.arguments.first()?.as_expression()?;
        if self.expr_references_untrusted_input(arg) {
            return Some("fs.readFile(userInput, ...)".to_string());
        }
        None
    }

    fn resolve_ssrf_callee<'b>(&self, call: &CallExpression<'b>) -> Option<String> {
        let is_http = match &call.callee {
            Expression::Identifier(id) => id.name == "fetch",
            _ => call.callee.as_member_expression().is_some_and(|mem| {
                let prop = member_prop_name(mem).unwrap_or("");
                let obj_name = match mem.object() {
                    Expression::Identifier(id) => id.name.as_str(),
                    _ => "",
                };
                (obj_name == "axios" && matches!(prop, "get" | "post" | "put" | "delete"))
                    || (matches!(obj_name, "http" | "https" | "request") && prop == "get")
            }),
        };
        if !is_http {
            return None;
        }
        let arg = call.arguments.first()?.as_expression()?;
        if self.expr_references_untrusted_input(arg) {
            return Some("fetch(untrustedUrl, ...)".to_string());
        }
        None
    }

    fn expr_references_untrusted_input<'b>(&self, expr: &Expression<'b>) -> bool {
        match expr {
            Expression::Identifier(id) => {
                let lower = id.name.to_ascii_lowercase();
                matches!(
                    lower.as_str(),
                    "userinput" | "user_input" | "user_path" | "targeturl" | "target_url"
                )
            }
            Expression::StaticMemberExpression(s) => {
                let prop = s.property.name.to_ascii_lowercase();
                if matches!(prop.as_str(), "query" | "params" | "body") {
                    if let Expression::Identifier(obj) = &s.object {
                        let o = obj.name.to_ascii_lowercase();
                        if matches!(o.as_str(), "req" | "request" | "ctx") {
                            return true;
                        }
                    }
                }
                self.expr_references_untrusted_input(&s.object)
            }
            Expression::ComputedMemberExpression(c) => {
                self.expr_references_untrusted_input(&c.object)
                    || self.expr_references_untrusted_input(&c.expression)
            }
            Expression::BinaryExpression(b) => {
                self.expr_references_untrusted_input(&b.left)
                    || self.expr_references_untrusted_input(&b.right)
            }
            Expression::TemplateLiteral(t) => t
                .expressions
                .iter()
                .any(|e| self.expr_references_untrusted_input(e)),
            Expression::CallExpression(c) => c
                .arguments
                .iter()
                .filter_map(|a| a.as_expression())
                .any(|e| self.expr_references_untrusted_input(e)),
            _ => false,
        }
    }

    fn resolve_weak_crypto_callee<'b>(&self, call: &CallExpression<'b>) -> Option<String> {
        if let Some(mem) = call.callee.as_member_expression() {
            if let Some(prop) = member_prop_name(mem) {
                if prop == "createHash" {
                    if let Some(first_arg) = call.arguments.first() {
                        if let Some(Expression::StringLiteral(s)) = first_arg.as_expression() {
                            if let Some(val_str) = s.value.as_str() {
                                let val = val_str.to_lowercase();
                                if val == "md5" || val == "sha1" {
                                    return Some(format!("createHash('{}')", val));
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn has_shell_true_option<'b>(&self, expr: &Expression<'b>) -> bool {
        if let Expression::ObjectExpression(obj) = expr {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
                        PropertyKey::StringLiteral(s) => s.value.as_str(),
                        _ => None,
                    };
                    if key == Some("shell") {
                        if let Expression::BooleanLiteral(b) = &p.value {
                            return b.value;
                        }
                        if let Expression::NumericLiteral(n) = &p.value {
                            return n.value == 1.0;
                        }
                    }
                }
            }
        }
        false
    }

    /// Evaluates if an expression argument is dynamic, interpolated, or concatenated.
    /// Pure string literals (e.g. "git status", 'ls') are recognized as SAFE (returns false).
    fn is_dynamic_or_concatenated<'b>(&self, expr: &Expression<'b>) -> bool {
        match expr {
            // Static string literal -> SAFE, not tainted
            Expression::StringLiteral(_) => false,
            // Numeric or boolean literal -> SAFE
            Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => false,
            // Template literal: if it has expressions, it is dynamic!
            Expression::TemplateLiteral(t) => !t.expressions.is_empty(),
            // Binary expression: e.g. "ping " + host
            Expression::BinaryExpression(_) => true,
            // Identifier variable: e.g. exec(cmd)
            Expression::Identifier(_) => true,
            // Member expression: e.g. exec(req.query.cmd)
            Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::PrivateFieldExpression(_) => true,
            // Call expression: e.g. exec(getCommand())
            Expression::CallExpression(_) => true,
            _ => true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_finding(
        &mut self,
        rule_id: &str,
        severity: &str,
        title: &str,
        cwe: Option<&str>,
        line: usize,
        sink: &str,
        remediation: &str,
    ) {
        let key = (rule_id.to_string(), line);
        if !self.reported_lines.insert(key) {
            return;
        }

        let mut cf = CodeFinding {
            rule_id: rule_id.to_string(),
            category: "SAST".to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            cwe: cwe.map(|c| c.to_string()),
            file_path: self.rel_path.to_string(),
            line,
            matched_sink: Some(sanitize_sink_signature(sink)),
            remediation: Some(remediation.to_string()),
            ..Default::default()
        };
        crate::scanner::sast::enrich_code_finding(&mut cf);
        self.findings.push(cf);
    }
}

/// Convert a byte offset in `source` to `(1-indexed line number, line snippet <=80 chars)`.
/// Handles both LF (`\n`) and Windows CRLF (`\r\n`) accurately.
fn span_to_line(byte_offset: usize, source: &str) -> (usize, String) {
    let clamped = byte_offset.min(source.len());
    let line_num = source.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1;
    let snippet = source
        .lines()
        .nth(line_num.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .chars()
        .take(80)
        .collect();
    (line_num, snippet)
}

trait SqlKeywordExt {
    fn pipe_sql_check(&self) -> bool;
}

impl SqlKeywordExt for str {
    fn pipe_sql_check(&self) -> bool {
        let lower = self.to_ascii_lowercase();
        (lower.contains("select ") && lower.contains(" from "))
            || lower.contains("insert into ")
            || (lower.contains("update ") && lower.contains(" set "))
            || lower.contains("delete from ")
    }
}

fn is_sensitive_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "SECRET_KEY"
            | "JWT_SECRET"
            | "JWT_SECRET_KEY"
            | "SIGNING_KEY"
            | "SESSION_SECRET"
            | "TOKEN_SECRET"
            | "API_SECRET"
            | "AUTH_SECRET"
            | "PRIVATE_KEY"
    )
}

fn line_snippet(source: &str, line_num: usize) -> &str {
    source.lines().nth(line_num.saturating_sub(1)).unwrap_or("")
}

fn member_prop_name<'a>(mem: &'a MemberExpression<'a>) -> Option<&'a str> {
    match mem {
        MemberExpression::StaticMemberExpression(s) => Some(s.property.name.as_str()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ast_sast_detects_multiline_exec_injection() {
        let code = r#"
const cp = require('child_process');

function runPing(targetHost) {
    cp.exec(
        "ping -c 1 " +
        targetHost
    );
}
"#;
        let res = scan_js_ts_ast("src/ping.js", code, SourceType::mjs());
        assert_eq!(res.findings.len(), 1);
        let f = &res.findings[0];
        assert_eq!(f.rule_id, "VEXA-SAST-001");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert_eq!(f.matched_sink.as_deref(), Some("child_process.exec(...)"));
        assert_eq!(f.line, 5);
    }

    #[test]
    fn test_ast_sast_suppresses_benign_static_literal_exec() {
        let code = r#"
const cp = require('child_process');

function checkGit() {
    cp.exec("git status");
}
"#;
        let res = scan_js_ts_ast("src/git.js", code, SourceType::mjs());
        assert_eq!(
            res.findings.len(),
            0,
            "Benign static literal exec should not be flagged"
        );
    }

    #[test]
    fn test_ast_sast_detects_template_sqli() {
        let code = r#"
async function getUser(db, userId) {
    return await db.query(
        `SELECT * FROM users WHERE id = ${userId}`
    );
}
"#;
        let res = scan_js_ts_ast("src/db.ts", code, SourceType::ts());
        assert_eq!(res.findings.len(), 1);
        let f = &res.findings[0];
        assert_eq!(f.rule_id, "VEXA-SAST-004");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(f.line, 3);
    }

    #[test]
    fn test_ast_sast_detects_spawn_shell_true() {
        let code = r#"
const { spawn } = require('child_process');

function run(cmd) {
    spawn('sh', ['-c', cmd], { shell: true });
}
"#;
        let res = scan_js_ts_ast("src/spawn.js", code, SourceType::mjs());
        assert_eq!(res.findings.len(), 1);
        let f = &res.findings[0];
        assert_eq!(f.rule_id, "VEXA-SAST-001");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert_eq!(f.line, 5);
    }

    #[test]
    fn test_ast_sast_suppresses_frontend_docs_mock_and_string_false_positives() {
        let tsx = "export function Documentation() {\r\n\
            const exampleSql = \"SELECT * FROM users WHERE id = \" + userId;\r\n\
            const pySnippet = 'cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")';\r\n\
            const evalExample = \"eval(userInput)\";\r\n\
            const md5Example = \"hashlib.md5(password)\";\r\n\
            return <pre>{exampleSql}{pySnippet}{evalExample}{md5Example} eval(x)</pre>;\r\n\
        }\r\n";
        let res = scan_js_ts_ast(
            "frontend/components/Documentation.tsx",
            tsx,
            SourceType::tsx(),
        );
        assert!(
            res.findings.is_empty(),
            "Docs/mock strings and JSX text must not trigger SAST findings: {:?}",
            res.findings
        );
    }

    #[test]
    fn test_ast_sast_xss_accurate_sink_and_dompurify_suppression() {
        let unsafe_mermaid = "export function Mermaid({ svg }: { svg: string }) {\r\n\
            return <div dangerouslySetInnerHTML={{ __html: svg }} />;\r\n\
        }\r\n";
        let res = scan_js_ts_ast(
            "frontend/components/Mermaid.tsx",
            unsafe_mermaid,
            SourceType::tsx(),
        );
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].rule_id, "VEXA-SAST-005");
        assert_eq!(res.findings[0].line, 2);
        assert_eq!(
            res.findings[0].matched_sink.as_deref(),
            Some("dangerouslySetInnerHTML={{ __html: ... }}")
        );

        let safe_mermaid = "import DOMPurify from 'dompurify';\n\
            export function Mermaid({ svg }: { svg: string }) {\n\
                return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(svg) }} />;\n\
            }\n";
        let safe_res = scan_js_ts_ast(
            "frontend/components/Mermaid.tsx",
            safe_mermaid,
            SourceType::tsx(),
        );
        assert!(
            safe_res.findings.is_empty(),
            "DOMPurify-sanitized dangerouslySetInnerHTML must not trigger XSS: {:?}",
            safe_res.findings
        );
    }

    #[test]
    fn test_ast_sast_detects_hardcoded_fallback_secret_crlf() {
        let ts = "export const PORT = process.env.PORT || \"3000\";\r\n\
            export const JWT_SECRET = process.env.JWT_SECRET || \"dev-fallback-secret\";\r\n";
        let res = scan_js_ts_ast("backend/config.ts", ts, SourceType::ts());
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].rule_id, "VEXA-SAST-012");
        assert_eq!(res.findings[0].cwe.as_deref(), Some("CWE-321"));
        assert_eq!(res.findings[0].line, 2);
    }
}
