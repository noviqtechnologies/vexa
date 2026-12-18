#![forbid(unsafe_code)]

//! Pure-Rust AST context verifier for JS/TS (`oxc_parser`) and Python (`rustpython-parser`).
//! Used by `arc-dlp` (`AstPatternEngine`) to filter out matches inside comments, docstrings,
//! or non-call string literals without requiring C-based `tree-sitter` parsers.

use oxc_allocator::Allocator;
use oxc_ast::ast::{CallExpression, JSXText, NewExpression, StringLiteral, TemplateLiteral};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use rustpython_parser::ast::{self, Expr, Mod, Ranged, Stmt};
use rustpython_parser::{parse, Mode};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstContextLang {
    JavaScript,
    TypeScript,
    Python,
}

/// Detects the source language from file extension or content heuristics.
pub fn detect_language(path: Option<&Path>, content: &str) -> AstContextLang {
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "py" | "pyw" => return AstContextLang::Python,
                "ts" | "tsx" | "mts" | "cts" => return AstContextLang::TypeScript,
                "js" | "jsx" | "mjs" | "cjs" => return AstContextLang::JavaScript,
                _ => {}
            }
        }
    }
    let mut head_end = content.len().min(4096);
    while head_end > 0 && !content.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let head = &content[..head_end];
    if head.contains("def ")
        || head.contains("os.system")
        || head.contains("subprocess.")
        || head.contains("f\"")
        || head.contains("f'")
    {
        AstContextLang::Python
    } else if head.contains("interface ")
        || head.contains(": string")
        || head.contains(": number")
        || head.contains(": boolean")
    {
        AstContextLang::TypeScript
    } else {
        AstContextLang::JavaScript
    }
}

/// Returns `true` if a regex/pattern candidate at `byte_offset` is in an executable AST context
/// for the given `category_group`:
/// - `1`: SQL interpolation — skip comments and Python standalone docstrings
/// - `2`: Eval / Exec — skip comments and non-call string literals
/// - `3`: `innerHTML` — skip comments and string literals
/// - `_`: Plaintext credentials — skip comments, allow inside strings
pub fn offset_allows_match(
    lang: AstContextLang,
    source: &str,
    byte_offset: usize,
    category_group: u8,
) -> bool {
    if byte_offset >= source.len() {
        return true;
    }
    match lang {
        AstContextLang::JavaScript | AstContextLang::TypeScript => {
            js_offset_allows_match(lang, source, byte_offset, category_group)
        }
        AstContextLang::Python => py_offset_allows_match(source, byte_offset, category_group),
    }
}

struct JsOffsetVisitor {
    offset: usize,
    in_string_literal: bool,
    in_jsx_text: bool,
    in_call: bool,
}

impl<'a> Visit<'a> for JsOffsetVisitor {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if (it.span.start as usize) <= self.offset && self.offset < (it.span.end as usize) {
            self.in_string_literal = true;
        }
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if (it.span.start as usize) <= self.offset && self.offset < (it.span.end as usize) {
            self.in_string_literal = true;
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_jsx_text(&mut self, it: &JSXText<'a>) {
        if (it.span.start as usize) <= self.offset && self.offset < (it.span.end as usize) {
            self.in_jsx_text = true;
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if (it.span.start as usize) <= self.offset && self.offset < (it.span.end as usize) {
            self.in_call = true;
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if (it.span.start as usize) <= self.offset && self.offset < (it.span.end as usize) {
            self.in_call = true;
        }
        walk::walk_new_expression(self, it);
    }
}

fn js_offset_allows_match(
    lang: AstContextLang,
    source: &str,
    byte_offset: usize,
    category_group: u8,
) -> bool {
    let allocator = Allocator::default();
    let source_type = match lang {
        AstContextLang::TypeScript => SourceType::tsx(),
        _ => SourceType::jsx(),
    };
    let ret = Parser::new(&allocator, source, source_type)
        .with_options(ParseOptions::default())
        .parse();

    if ret.program.body.is_empty() && !ret.diagnostics.is_empty() {
        return !line_starts_with_comment(source, byte_offset, "//");
    }

    for comment in &ret.program.comments {
        let start = comment.span.start as usize;
        let end = comment.span.end as usize;
        if byte_offset >= start && byte_offset < end {
            return false;
        }
    }

    let mut visitor = JsOffsetVisitor {
        offset: byte_offset,
        in_string_literal: false,
        in_jsx_text: false,
        in_call: false,
    };
    visitor.visit_program(&ret.program);

    if visitor.in_jsx_text && matches!(category_group, 1..=3) {
        return false;
    }

    eval_category_rules(
        category_group,
        visitor.in_string_literal,
        visitor.in_call,
        false,
    )
}

#[derive(Default)]
struct PyContextState {
    string_spans: Vec<(usize, usize)>,
    in_string_literal: bool,
    in_call: bool,
    in_docstring: bool,
}

fn py_offset_allows_match(source: &str, byte_offset: usize, category_group: u8) -> bool {
    let Ok(Mod::Module(module)) = parse(source, Mode::Module, "<snippet>") else {
        return !line_starts_with_comment(source, byte_offset, "#");
    };

    let mut state = PyContextState::default();
    for stmt in &module.body {
        visit_py_stmt(stmt, byte_offset, &mut state);
    }

    // Check if byte_offset is inside a `#` comment on its line (and not inside a string span).
    let line_start = source[..byte_offset]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let line_prefix = &source[line_start..byte_offset];
    for (rel_idx, ch) in line_prefix.char_indices() {
        if ch == '#' {
            let abs_hash = line_start + rel_idx;
            let inside_str = state
                .string_spans
                .iter()
                .any(|&(s, e)| abs_hash >= s && abs_hash < e);
            if !inside_str {
                return false;
            }
        }
    }

    eval_category_rules(
        category_group,
        state.in_string_literal,
        state.in_call,
        state.in_docstring,
    )
}

fn visit_py_stmt(stmt: &Stmt, offset: usize, state: &mut PyContextState) {
    match stmt {
        Stmt::Expr(expr_stmt) => {
            if let Expr::Constant(c) = expr_stmt.value.as_ref() {
                if matches!(c.value, ast::Constant::Str(_)) {
                    let s = expr_stmt.range().start().to_usize();
                    let e = expr_stmt.range().end().to_usize();
                    if offset >= s && offset < e {
                        state.in_docstring = true;
                    }
                }
            }
            visit_py_expr(&expr_stmt.value, offset, state);
        }
        Stmt::FunctionDef(f) => {
            for s in &f.body {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::AsyncFunctionDef(f) => {
            for s in &f.body {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::ClassDef(c) => {
            for s in &c.body {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::Assign(a) => {
            visit_py_expr(&a.value, offset, state);
        }
        Stmt::AnnAssign(a) => {
            if let Some(v) = &a.value {
                visit_py_expr(v, offset, state);
            }
        }
        Stmt::AugAssign(a) => {
            visit_py_expr(&a.value, offset, state);
        }
        Stmt::Return(r) => {
            if let Some(v) = &r.value {
                visit_py_expr(v, offset, state);
            }
        }
        Stmt::If(i) => {
            visit_py_expr(&i.test, offset, state);
            for s in &i.body {
                visit_py_stmt(s, offset, state);
            }
            for s in &i.orelse {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::For(f) => {
            visit_py_expr(&f.iter, offset, state);
            for s in &f.body {
                visit_py_stmt(s, offset, state);
            }
            for s in &f.orelse {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::While(w) => {
            visit_py_expr(&w.test, offset, state);
            for s in &w.body {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::With(w) => {
            for item in &w.items {
                visit_py_expr(&item.context_expr, offset, state);
            }
            for s in &w.body {
                visit_py_stmt(s, offset, state);
            }
        }
        Stmt::Try(t) => {
            for s in &t.body {
                visit_py_stmt(s, offset, state);
            }
            for h in &t.handlers {
                let ast::ExceptHandler::ExceptHandler(eh) = h;
                for s in &eh.body {
                    visit_py_stmt(s, offset, state);
                }
            }
            for s in &t.orelse {
                visit_py_stmt(s, offset, state);
            }
            for s in &t.finalbody {
                visit_py_stmt(s, offset, state);
            }
        }
        _ => {}
    }
}

fn visit_py_expr(expr: &Expr, offset: usize, state: &mut PyContextState) {
    let s = expr.range().start().to_usize();
    let e = expr.range().end().to_usize();
    match expr {
        Expr::Constant(c) if matches!(c.value, ast::Constant::Str(_)) => {
            state.string_spans.push((s, e));
            if offset >= s && offset < e {
                state.in_string_literal = true;
            }
        }
        Expr::JoinedStr(js) => {
            state.string_spans.push((s, e));
            if offset >= s && offset < e {
                state.in_string_literal = true;
            }
            for v in &js.values {
                visit_py_expr(v, offset, state);
            }
        }
        Expr::FormattedValue(fv) => {
            visit_py_expr(&fv.value, offset, state);
        }
        Expr::Call(call) => {
            if offset >= s && offset < e {
                state.in_call = true;
            }
            visit_py_expr(&call.func, offset, state);
            for arg in &call.args {
                visit_py_expr(arg, offset, state);
            }
            for kw in &call.keywords {
                visit_py_expr(&kw.value, offset, state);
            }
        }
        Expr::BinOp(b) => {
            visit_py_expr(&b.left, offset, state);
            visit_py_expr(&b.right, offset, state);
        }
        Expr::Attribute(a) => {
            visit_py_expr(&a.value, offset, state);
        }
        Expr::Subscript(sub) => {
            visit_py_expr(&sub.value, offset, state);
            visit_py_expr(&sub.slice, offset, state);
        }
        Expr::List(l) => {
            for el in &l.elts {
                visit_py_expr(el, offset, state);
            }
        }
        Expr::Tuple(t) => {
            for el in &t.elts {
                visit_py_expr(el, offset, state);
            }
        }
        Expr::Dict(d) => {
            for k in d.keys.iter().flatten() {
                visit_py_expr(k, offset, state);
            }
            for v in &d.values {
                visit_py_expr(v, offset, state);
            }
        }
        _ => {}
    }
}

fn eval_category_rules(
    category_group: u8,
    in_string_literal: bool,
    in_call: bool,
    in_docstring: bool,
) -> bool {
    match category_group {
        1 => !in_docstring,
        2 => !in_string_literal || in_call,
        3 => !in_string_literal,
        _ => true,
    }
}

fn line_starts_with_comment(source: &str, byte_offset: usize, prefix: &str) -> bool {
    let line_start = source[..byte_offset]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    source[line_start..].trim_start().starts_with(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_comments_and_non_call_strings_are_filtered() {
        let js = "// eval(req.body.x)\nconst msg = \"eval(req.body.x)\";\neval(req.body.x);\n";
        let comment_off = js.find("eval").unwrap();
        let str_off = js.match_indices("eval").nth(1).unwrap().0;
        let call_off = js.match_indices("eval").nth(2).unwrap().0;
        assert!(!offset_allows_match(
            AstContextLang::JavaScript,
            js,
            comment_off,
            2
        ));
        assert!(!offset_allows_match(
            AstContextLang::JavaScript,
            js,
            str_off,
            2
        ));
        assert!(offset_allows_match(
            AstContextLang::JavaScript,
            js,
            call_off,
            2
        ));
    }

    #[test]
    fn python_comments_and_docstrings_are_filtered() {
        let py = "def f(uid):\n    \"\"\"SELECT * FROM users WHERE id = {uid}\"\"\"\n    # SELECT * FROM users WHERE id = {uid}\n    q = f\"SELECT * FROM users WHERE id = {uid}\"\n";
        let doc_off = py.find("SELECT").unwrap();
        let comment_off = py.match_indices("SELECT").nth(1).unwrap().0;
        let code_off = py.match_indices("SELECT").nth(2).unwrap().0;
        assert!(!offset_allows_match(AstContextLang::Python, py, doc_off, 1));
        assert!(!offset_allows_match(
            AstContextLang::Python,
            py,
            comment_off,
            1
        ));
        assert!(offset_allows_match(AstContextLang::Python, py, code_off, 1));
    }

    #[test]
    fn jsx_text_and_crlf_are_filtered_for_sast_groups() {
        let tsx = "export function Docs() {\r\n  return (\r\n    <pre>\r\n      cursor.execute(f\"SELECT * FROM users WHERE id = {id}\")\r\n      eval(userInput)\r\n    </pre>\r\n  );\r\n}\r\n";
        let sql_off = tsx.find("SELECT").unwrap();
        let eval_off = tsx.find("eval").unwrap();
        assert!(!offset_allows_match(
            AstContextLang::TypeScript,
            tsx,
            sql_off,
            1
        ));
        assert!(!offset_allows_match(
            AstContextLang::TypeScript,
            tsx,
            eval_off,
            2
        ));
        assert!(!offset_allows_match(
            AstContextLang::TypeScript,
            tsx,
            eval_off,
            3
        ));
    }
}
