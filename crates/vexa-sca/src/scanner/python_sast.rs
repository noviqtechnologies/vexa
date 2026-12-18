#![forbid(unsafe_code)]

use crate::scanner::sast::{sanitize_sink_signature, CodeFinding};
use rustpython_parser::ast::{self, Constant, Expr, Mod, Ranged, Stmt};
use rustpython_parser::{parse, Mode};
use std::collections::{HashMap, HashSet};

/// Result of AST-based SAST scanning for a single Python source file or notebook code block.
pub struct PyAstSastResult {
    pub findings: Vec<CodeFinding>,
    pub parse_failed: bool,
    pub parse_error: Option<String>,
}

struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(src: &str) -> Self {
        let mut starts = vec![0usize];
        for (i, b) in src.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        Self { starts }
    }

    fn line_for_offset(&self, offset: usize) -> usize {
        match self.starts.binary_search(&offset) {
            Ok(idx) => idx + 1,
            Err(idx) => idx.max(1),
        }
    }
}

/// Scans Python 3 source code using `rustpython-parser` AST traversal.
/// Provides multi-line, alias-aware sink identification and intra-procedural taint verification
/// while ignoring comments and docstrings.
pub fn scan_python_ast(rel_path: &str, source: &str) -> PyAstSastResult {
    let parsed = match parse(source, Mode::Module, "<vexa>") {
        Ok(m) => m,
        Err(e) => {
            return PyAstSastResult {
                findings: Vec::new(),
                parse_failed: true,
                parse_error: Some(format!("{e}")),
            };
        }
    };

    let Mod::Module(module) = parsed else {
        return PyAstSastResult {
            findings: Vec::new(),
            parse_failed: false,
            parse_error: None,
        };
    };

    let line_idx = LineIndex::new(source);
    let mut state = PySastVisitor {
        rel_path,
        line_idx: &line_idx,
        module_aliases: HashMap::new(),
        named_aliases: HashMap::new(),
        tainted_vars: HashSet::new(),
        tainted_sql_vars: HashSet::new(),
        tainted_prompt_vars: HashSet::new(),
        findings: Vec::new(),
        reported_lines: HashSet::new(),
    };

    state.walk_stmts(&module.body);

    PyAstSastResult {
        findings: state.findings,
        parse_failed: false,
        parse_error: None,
    }
}

struct PySastVisitor<'a> {
    rel_path: &'a str,
    line_idx: &'a LineIndex,
    /// `local_alias -> canonical_module` (e.g. `sp -> subprocess`, `os -> os`)
    module_aliases: HashMap<String, String>,
    /// `local_name -> (canonical_module, symbol)` (e.g. `loads -> (pickle, loads)`)
    named_aliases: HashMap<String, (String, String)>,
    tainted_vars: HashSet<String>,
    tainted_sql_vars: HashSet<String>,
    tainted_prompt_vars: HashSet<String>,
    findings: Vec<CodeFinding>,
    reported_lines: HashSet<(String, usize)>,
}

impl<'a> PySastVisitor<'a> {
    #[allow(clippy::too_many_arguments)]
    fn add_finding(
        &mut self,
        rule_id: &str,
        severity: &str,
        title: &str,
        cwe: Option<&str>,
        line: usize,
        matched_sink: &str,
        remediation: &str,
    ) {
        if !self.reported_lines.insert((rule_id.to_string(), line)) {
            return;
        }
        let mut cf = CodeFinding {
            rule_id: rule_id.to_string(),
            category: "SAST".to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            cwe: cwe.map(str::to_string),
            file_path: self.rel_path.to_string(),
            line,
            matched_sink: Some(sanitize_sink_signature(matched_sink)),
            remediation: Some(remediation.to_string()),
            ..Default::default()
        };
        crate::scanner::sast::enrich_code_finding(&mut cf);
        self.findings.push(cf);
    }

    fn walk_stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            self.walk_stmt(stmt);
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    let full = alias.name.as_str();
                    let top = full.split('.').next().unwrap_or(full);
                    let local = alias.asname.as_ref().map(|a| a.as_str()).unwrap_or(top);
                    self.module_aliases
                        .insert(local.to_string(), full.to_string());
                    self.module_aliases.insert(top.to_string(), top.to_string());
                }
            }
            Stmt::ImportFrom(imp) => {
                if imp.level.map(|l| l.to_usize()).unwrap_or(0) > 0 {
                    return;
                }
                if let Some(mod_id) = &imp.module {
                    let mod_name = mod_id.as_str();
                    for alias in &imp.names {
                        let orig = alias.name.as_str();
                        if orig == "*" {
                            continue;
                        }
                        let local = alias.asname.as_ref().map(|a| a.as_str()).unwrap_or(orig);
                        self.named_aliases
                            .insert(local.to_string(), (mod_name.to_string(), orig.to_string()));
                    }
                }
            }
            Stmt::FunctionDef(f) => {
                let saved_taint = (
                    self.tainted_vars.clone(),
                    self.tainted_sql_vars.clone(),
                    self.tainted_prompt_vars.clone(),
                );
                for arg in f.args.args.iter().chain(f.args.kwonlyargs.iter()) {
                    let name = arg.def.arg.as_str();
                    if is_tainted_param_name(name) {
                        self.tainted_vars.insert(name.to_string());
                    }
                }
                self.walk_stmts(&f.body);
                self.tainted_vars = saved_taint.0;
                self.tainted_sql_vars = saved_taint.1;
                self.tainted_prompt_vars = saved_taint.2;
            }
            Stmt::AsyncFunctionDef(f) => {
                let saved_taint = (
                    self.tainted_vars.clone(),
                    self.tainted_sql_vars.clone(),
                    self.tainted_prompt_vars.clone(),
                );
                for arg in f.args.args.iter().chain(f.args.kwonlyargs.iter()) {
                    let name = arg.def.arg.as_str();
                    if is_tainted_param_name(name) {
                        self.tainted_vars.insert(name.to_string());
                    }
                }
                self.walk_stmts(&f.body);
                self.tainted_vars = saved_taint.0;
                self.tainted_sql_vars = saved_taint.1;
                self.tainted_prompt_vars = saved_taint.2;
            }
            Stmt::ClassDef(c) => {
                self.walk_stmts(&c.body);
            }
            Stmt::Assign(a) => {
                self.walk_expr(&a.value);
                let is_tainted = self.is_tainted_expr(&a.value);
                let is_dyn_sql = self.is_dynamic_sql_expr(&a.value);
                let is_dyn_prompt = self.is_dynamic_expr(&a.value) && is_tainted;
                for target in &a.targets {
                    if let Expr::Name(n) = target {
                        let var = n.id.as_str().to_string();
                        if is_tainted {
                            self.tainted_vars.insert(var.clone());
                        }
                        if is_dyn_sql {
                            self.tainted_sql_vars.insert(var.clone());
                        }
                        if is_dyn_prompt {
                            self.tainted_prompt_vars.insert(var);
                        }
                    }
                }
            }
            Stmt::AnnAssign(a) => {
                if let Some(val) = &a.value {
                    self.walk_expr(val);
                    let is_tainted = self.is_tainted_expr(val);
                    let is_dyn_sql = self.is_dynamic_sql_expr(val);
                    let is_dyn_prompt = self.is_dynamic_expr(val) && is_tainted;
                    if let Expr::Name(n) = &*a.target {
                        let var = n.id.as_str().to_string();
                        if is_tainted {
                            self.tainted_vars.insert(var.clone());
                        }
                        if is_dyn_sql {
                            self.tainted_sql_vars.insert(var.clone());
                        }
                        if is_dyn_prompt {
                            self.tainted_prompt_vars.insert(var);
                        }
                    }
                }
            }
            Stmt::AugAssign(a) => {
                self.walk_expr(&a.value);
                if let Expr::Name(n) = &*a.target {
                    if self.is_tainted_expr(&a.value) {
                        self.tainted_vars.insert(n.id.as_str().to_string());
                    }
                }
            }
            Stmt::Return(r) => {
                if let Some(val) = &r.value {
                    self.walk_expr(val);
                }
            }
            Stmt::Expr(e) => {
                // Skip standalone string expressions (module/class/function docstrings)
                if !matches!(&*e.value, Expr::Constant(c) if matches!(c.value, Constant::Str(_))) {
                    self.walk_expr(&e.value);
                }
            }
            Stmt::If(i) => {
                self.walk_expr(&i.test);
                self.walk_stmts(&i.body);
                self.walk_stmts(&i.orelse);
            }
            Stmt::For(f) => {
                self.walk_expr(&f.iter);
                self.walk_stmts(&f.body);
                self.walk_stmts(&f.orelse);
            }
            Stmt::AsyncFor(f) => {
                self.walk_expr(&f.iter);
                self.walk_stmts(&f.body);
                self.walk_stmts(&f.orelse);
            }
            Stmt::While(w) => {
                self.walk_expr(&w.test);
                self.walk_stmts(&w.body);
                self.walk_stmts(&w.orelse);
            }
            Stmt::With(w) => {
                for item in &w.items {
                    self.walk_expr(&item.context_expr);
                }
                self.walk_stmts(&w.body);
            }
            Stmt::AsyncWith(w) => {
                for item in &w.items {
                    self.walk_expr(&item.context_expr);
                }
                self.walk_stmts(&w.body);
            }
            Stmt::Try(t) => {
                self.walk_stmts(&t.body);
                self.walk_stmts(&t.orelse);
                self.walk_stmts(&t.finalbody);
                for h in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(eh) = h;
                    self.walk_stmts(&eh.body);
                }
            }
            Stmt::TryStar(t) => {
                self.walk_stmts(&t.body);
                self.walk_stmts(&t.orelse);
                self.walk_stmts(&t.finalbody);
                for h in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(eh) = h;
                    self.walk_stmts(&eh.body);
                }
            }
            Stmt::Raise(r) => {
                if let Some(exc) = &r.exc {
                    self.walk_expr(exc);
                }
            }
            Stmt::Assert(a) => {
                self.walk_expr(&a.test);
            }
            _ => {}
        }
    }

    fn walk_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Call(call) => {
                self.check_call(call);
                self.walk_expr(&call.func);
                for arg in &call.args {
                    self.walk_expr(arg);
                }
                for kw in &call.keywords {
                    self.walk_expr(&kw.value);
                }
            }
            Expr::Await(a) => self.walk_expr(&a.value),
            Expr::BinOp(b) => {
                self.walk_expr(&b.left);
                self.walk_expr(&b.right);
            }
            Expr::UnaryOp(u) => self.walk_expr(&u.operand),
            Expr::BoolOp(b) => {
                for v in &b.values {
                    self.walk_expr(v);
                }
            }
            Expr::Compare(c) => {
                self.walk_expr(&c.left);
                for comp in &c.comparators {
                    self.walk_expr(comp);
                }
            }
            Expr::IfExp(i) => {
                self.walk_expr(&i.test);
                self.walk_expr(&i.body);
                self.walk_expr(&i.orelse);
            }
            Expr::JoinedStr(j) => {
                for v in &j.values {
                    self.walk_expr(v);
                }
            }
            Expr::FormattedValue(fv) => self.walk_expr(&fv.value),
            Expr::List(l) => {
                for e in &l.elts {
                    self.walk_expr(e);
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.walk_expr(e);
                }
            }
            Expr::Set(s) => {
                for e in &s.elts {
                    self.walk_expr(e);
                }
            }
            Expr::Dict(d) => {
                for k in d.keys.iter().flatten() {
                    self.walk_expr(k);
                }
                for v in &d.values {
                    self.walk_expr(v);
                }
            }
            Expr::Attribute(a) => self.walk_expr(&a.value),
            Expr::Subscript(s) => {
                self.walk_expr(&s.value);
                self.walk_expr(&s.slice);
            }
            Expr::Lambda(l) => self.walk_expr(&l.body),
            _ => {}
        }
    }

    /// Resolve a call target into canonical dotted segments (e.g. `["subprocess", "run"]`, `["pickle", "loads"]`).
    fn resolve_callee_path(&self, func: &Expr) -> Vec<String> {
        let mut chain = Vec::new();
        let mut cur = func;
        while let Expr::Attribute(attr) = cur {
            chain.push(attr.attr.as_str().to_string());
            cur = &attr.value;
        }
        if let Expr::Name(n) = cur {
            let ident = n.id.as_str();
            chain.reverse();
            if chain.is_empty() {
                if let Some((mod_name, sym)) = self.named_aliases.get(ident) {
                    let mut resolved: Vec<String> =
                        mod_name.split('.').map(str::to_string).collect();
                    resolved.push(sym.clone());
                    return resolved;
                }
                return vec![ident.to_string()];
            }
            if let Some(canon_mod) = self.module_aliases.get(ident) {
                let mut resolved: Vec<String> = canon_mod.split('.').map(str::to_string).collect();
                resolved.extend(chain);
                return resolved;
            }
            if let Some((mod_name, sym)) = self.named_aliases.get(ident) {
                let mut resolved: Vec<String> = mod_name.split('.').map(str::to_string).collect();
                resolved.push(sym.clone());
                resolved.extend(chain);
                return resolved;
            }
            let mut raw = vec![ident.to_string()];
            raw.extend(chain);
            return raw;
        }
        chain.reverse();
        chain
    }

    fn kw_arg<'b>(&self, call: &'b ast::ExprCall, name: &str) -> Option<&'b Expr> {
        call.keywords.iter().find_map(|kw| {
            kw.arg
                .as_ref()
                .filter(|id| id.as_str() == name)
                .map(|_| &kw.value)
        })
    }

    fn is_bool_const(expr: &Expr, expected: bool) -> bool {
        matches!(expr, Expr::Constant(c) if matches!(c.value, Constant::Bool(b) if b == expected))
    }

    fn is_str_const(expr: &Expr) -> Option<&str> {
        match expr {
            Expr::Constant(c) => match &c.value {
                Constant::Str(s) => Some(s.as_str()),
                _ => None,
            },
            _ => None,
        }
    }

    fn check_call(&mut self, call: &ast::ExprCall) {
        let path = self.resolve_callee_path(&call.func);
        if path.is_empty() {
            return;
        }
        let line = self
            .line_idx
            .line_for_offset(call.range().start().to_usize());
        let joined = path.join(".");
        let last = path.last().map(String::as_str).unwrap_or("");

        // 1. VEXA-SAST-001: OS Command Injection (CWE-78)
        if joined == "os.system" {
            self.add_finding(
                "VEXA-SAST-001",
                "CRITICAL",
                "OS Command Injection",
                Some("CWE-78"),
                line,
                "os.system(...)",
                "Replace os.system() with subprocess.run([cmd, arg1], shell=False) to prevent shell command injection.",
            );
            return;
        }
        if joined == "os.popen" {
            self.add_finding(
                "VEXA-SAST-001",
                "CRITICAL",
                "OS Command Injection",
                Some("CWE-78"),
                line,
                "os.popen(...)",
                "Replace os.popen() with subprocess.run([cmd, arg1], shell=False, capture_output=True).",
            );
            return;
        }
        if matches!(
            joined.as_str(),
            "subprocess.run"
                | "subprocess.call"
                | "subprocess.Popen"
                | "subprocess.check_output"
                | "subprocess.check_call"
        ) && self
            .kw_arg(call, "shell")
            .is_some_and(|e| Self::is_bool_const(e, true))
        {
            self.add_finding(
                "VEXA-SAST-001",
                "CRITICAL",
                "OS Command Injection",
                Some("CWE-78"),
                line,
                "subprocess(..., shell=True)",
                "Pass command arguments as a list and set shell=False in subprocess calls.",
            );
            return;
        }

        // 2. VEXA-SAST-002: Dynamic Code Evaluation (CWE-94)
        if path.len() == 1 && matches!(last, "eval" | "exec") {
            let sink = if last == "eval" {
                "eval(...)"
            } else {
                "exec(...)"
            };
            let rem = if last == "eval" {
                "Replace eval() with ast.literal_eval() or JSON parsing (json.loads)."
            } else {
                "Avoid executing dynamic Python code strings with exec()."
            };
            self.add_finding(
                "VEXA-SAST-002",
                "HIGH",
                "Arbitrary Code Execution via Dynamic Evaluation",
                Some("CWE-94"),
                line,
                sink,
                rem,
            );
            return;
        }

        // 3. VEXA-SAST-003: Insecure Deserialization & Unsafe Model Loading (CWE-502)
        if matches!(
            joined.as_str(),
            "pickle.loads"
                | "pickle.load"
                | "cPickle.loads"
                | "cPickle.load"
                | "_pickle.loads"
                | "_pickle.load"
                | "cloudpickle.loads"
                | "cloudpickle.load"
                | "dill.loads"
                | "dill.load"
                | "marshal.loads"
                | "marshal.load"
        ) {
            self.add_finding(
                "VEXA-SAST-003",
                "CRITICAL",
                "Insecure Deserialization of Untrusted Data",
                Some("CWE-502"),
                line,
                "pickle.loads(...)",
                "Do not unpickle untrusted data. Use JSON or a schema-validated format like Pydantic/Protobuf.",
            );
            return;
        }
        if joined == "torch.load" {
            let safe = self
                .kw_arg(call, "weights_only")
                .is_some_and(|e| Self::is_bool_const(e, true));
            if !safe {
                self.add_finding(
                    "VEXA-SAST-003",
                    "CRITICAL",
                    "Insecure Deserialization of Untrusted Data",
                    Some("CWE-502"),
                    line,
                    "torch.load(...)",
                    "Pass weights_only=True to torch.load() or migrate model checkpoints to SafeTensors.",
                );
                return;
            }
        }
        if joined == "joblib.load" {
            self.add_finding(
                "VEXA-SAST-003",
                "CRITICAL",
                "Insecure Deserialization of Untrusted Data",
                Some("CWE-502"),
                line,
                "joblib.load(...)",
                "joblib.load() uses pickle under the hood and can execute arbitrary code; verify model provenance or use SafeTensors/ONNX.",
            );
            return;
        }
        if joined == "yaml.load" {
            let safe_loader = self.kw_arg(call, "Loader").is_some_and(|e| {
                let p = self.resolve_callee_path(e).join(".");
                p.ends_with("SafeLoader") || p.ends_with("CSafeLoader")
            });
            if !safe_loader {
                self.add_finding(
                    "VEXA-SAST-003",
                    "CRITICAL",
                    "Insecure Deserialization of Untrusted Data",
                    Some("CWE-502"),
                    line,
                    "yaml.load(...)",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader to prevent arbitrary object instantiation.",
                );
                return;
            }
        }
        if last == "from_pretrained"
            && self
                .kw_arg(call, "trust_remote_code")
                .is_some_and(|e| Self::is_bool_const(e, true))
        {
            self.add_finding(
                "VEXA-SAST-003",
                "CRITICAL",
                "Untrusted Remote Code Execution in Model Loader (trust_remote_code=True)",
                Some("CWE-502"),
                line,
                "from_pretrained(..., trust_remote_code=True)",
                "Pin verified model revisions/hashes and avoid trust_remote_code=True on unreviewed Hugging Face repositories.",
            );
            return;
        }

        // 4. VEXA-SAST-004: SQL Injection (CWE-89)
        if matches!(last, "execute" | "executemany" | "executescript" | "raw")
            || joined == "sqlalchemy.text"
        {
            if let Some(first_arg) = call.args.first() {
                if self.is_dynamic_sql_expr(first_arg)
                    || matches!(first_arg, Expr::Name(n) if self.tainted_sql_vars.contains(n.id.as_str()))
                {
                    self.add_finding(
                        "VEXA-SAST-004",
                        "CRITICAL",
                        "SQL Injection via Unparameterized Query",
                        Some("CWE-89"),
                        line,
                        "cursor.execute(f\"SELECT ...\")",
                        "Use parameterized queries / prepared statements instead of string concatenation or template interpolation.",
                    );
                    return;
                }
            }
        }

        // 5. VEXA-SAST-006: Path Traversal (CWE-22)
        if (path.len() == 1 && last == "open")
            || (path.len() >= 2
                && matches!(
                    last,
                    "read_text" | "write_text" | "read_bytes" | "write_bytes"
                ))
        {
            let target_arg = if last == "open" {
                call.args.first()
            } else if let Expr::Attribute(attr) = &*call.func {
                Some(&*attr.value)
            } else {
                None
            };
            if let Some(arg) = target_arg {
                if self.is_tainted_expr(arg) && !Self::is_str_const(arg).is_some() {
                    self.add_finding(
                        "VEXA-SAST-006",
                        "CRITICAL",
                        "Path Traversal / Arbitrary File Access",
                        Some("CWE-22"),
                        line,
                        "open(user_path, ...)",
                        "Validate paths against an allowlist and ensure canonical paths stay inside the intended root directory.",
                    );
                    return;
                }
            }
        }

        // 6. VEXA-SAST-007: Weak Cryptographic Hash (CWE-327)
        if matches!(joined.as_str(), "hashlib.md5" | "hashlib.sha1")
            || (joined == "hashlib.new"
                && call
                    .args
                    .first()
                    .and_then(|e| Self::is_str_const(e))
                    .is_some_and(|alg| matches!(alg.to_ascii_lowercase().as_str(), "md5" | "sha1")))
        {
            let non_security = self
                .kw_arg(call, "usedforsecurity")
                .is_some_and(|e| Self::is_bool_const(e, false));
            if !non_security {
                let (sink, rem) = if joined.ends_with("md5")
                    || call
                        .args
                        .first()
                        .and_then(|e| Self::is_str_const(e))
                        .is_some_and(|a| a.eq_ignore_ascii_case("md5"))
                {
                    (
                        "md5.New() / hashlib.md5(...)",
                        "Replace MD5 with SHA-256 (hashlib.sha256) or Argon2/bcrypt for password hashing.",
                    )
                } else {
                    (
                        "sha1.New() / hashlib.sha1(...)",
                        "Replace SHA-1 with SHA-256 (hashlib.sha256) for collision-resistant cryptographic hashing.",
                    )
                };
                self.add_finding(
                    "VEXA-SAST-007",
                    "MEDIUM",
                    "Use of Broken or Risky Cryptographic Hash (MD5/SHA-1)",
                    Some("CWE-327"),
                    line,
                    sink,
                    rem,
                );
                return;
            }
        }

        // 7. VEXA-SAST-008: Disabled TLS Verification (CWE-295)
        if (path.first().map(String::as_str) == Some("requests")
            || path.first().map(String::as_str) == Some("httpx"))
            && self
                .kw_arg(call, "verify")
                .is_some_and(|e| Self::is_bool_const(e, false))
        {
            self.add_finding(
                "VEXA-SAST-008",
                "HIGH",
                "Improper TLS Certificate Validation (verify=False)",
                Some("CWE-295"),
                line,
                "requests.get(..., verify=False)",
                "Enable TLS certificate verification (verify=True) or provide a trusted CA bundle path.",
            );
            // Do not return early: the same call may also exhibit SSRF (VEXA-SAST-009).
        }
        if joined == "ssl._create_unverified_context" {
            self.add_finding(
                "VEXA-SAST-008",
                "HIGH",
                "Improper TLS Certificate Validation (_create_unverified_context)",
                Some("CWE-295"),
                line,
                "ssl._create_unverified_context()",
                "Use ssl.create_default_context() with full certificate and hostname verification.",
            );
            return;
        }

        // 8. VEXA-SAST-009: Server-Side Request Forgery (SSRF) (CWE-918)
        if matches!(
            joined.as_str(),
            "requests.get"
                | "requests.post"
                | "requests.put"
                | "requests.delete"
                | "requests.request"
                | "httpx.get"
                | "httpx.post"
                | "httpx.put"
                | "httpx.delete"
                | "httpx.request"
                | "urllib.request.urlopen"
        ) {
            let target_url = if joined.ends_with(".request") {
                self.kw_arg(call, "url").or_else(|| call.args.get(1))
            } else {
                self.kw_arg(call, "url").or_else(|| call.args.first())
            };
            if let Some(u) = target_url {
                if self.is_tainted_expr(u) && Self::is_str_const(u).is_none() {
                    self.add_finding(
                        "VEXA-SAST-009",
                        "HIGH",
                        "Server-Side Request Forgery (SSRF) via Untrusted URL",
                        Some("CWE-918"),
                        line,
                        "requests.get(untrusted_url, ...)",
                        "Validate target URLs against a strict domain allowlist and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
                    );
                    return;
                }
            }
        }

        // 9. VEXA-SAST-010: AI Prompt Injection Sink (dynamic untrusted interpolation in system/prompt template)
        if self.is_llm_prompt_sink(&joined, last) && self.call_has_tainted_prompt(call) {
            self.add_finding(
                "VEXA-SAST-010",
                "HIGH",
                "Prompt Injection Risk via Unsanitized System/Template Interpolation",
                Some("CWE-94"),
                line,
                "llm.completions.create(messages=...)",
                "Separate trusted system instructions from untrusted user input using structured role messages rather than string interpolation into system prompts.",
            );
            return;
        }

        // 10. VEXA-SAST-011: Unsafe Archive Extraction / Zip Slip & Zip Bomb (CWE-409 / CWE-22)
        if last == "extractall" {
            self.add_finding(
                "VEXA-SAST-011",
                "MEDIUM",
                "Unsafe Archive Extraction via extractall()",
                Some("CWE-409"),
                line,
                "archive.extractall(...)",
                "Validate member paths against the extraction root and enforce per-entry and aggregate byte budgets before extracting.",
            );
            return;
        }

        // 11. VEXA-SAST-005: Server-Side HTML/PDF XSS via Unescaped Markup (CWE-79)
        if matches!(
            last,
            "HTMLResponse" | "Markup" | "render_template_string" | "CreatePDF"
        ) || joined == "pisa.CreatePDF"
        {
            if let Some(first_arg) = call.args.first() {
                let is_dynamic_or_tainted = self.is_dynamic_expr(first_arg)
                    || self.is_tainted_expr(first_arg)
                    || (last == "CreatePDF" && Self::is_str_const(first_arg).is_none());
                if is_dynamic_or_tainted && Self::is_str_const(first_arg).is_none() {
                    let sink = if last == "CreatePDF" {
                        "pisa.CreatePDF(unescaped_html, ...)"
                    } else {
                        "HTMLResponse(unescaped_html)"
                    };
                    self.add_finding(
                        "VEXA-SAST-005",
                        "HIGH",
                        "Cross-Site Scripting (XSS) via Raw DOM/HTML Injection",
                        Some("CWE-79"),
                        line,
                        sink,
                        "HTML-escape all dynamic fields (e.g., html.escape) or use an auto-escaping template engine before rendering HTML/PDF.",
                    );
                    return;
                }
            }
        }

        // 12. VEXA-SAST-012: Hard-coded Cryptographic/Signing Fallback Secret (CWE-321)
        if matches!(joined.as_str(), "os.getenv" | "os.environ.get") {
            if let Some(env_name) = call.args.first().and_then(Self::is_str_const) {
                if is_sensitive_python_secret_env(env_name) {
                    let fallback = call
                        .args
                        .get(1)
                        .or_else(|| self.kw_arg(call, "default"))
                        .and_then(Self::is_str_const);
                    if fallback.is_some_and(|s| !s.trim().is_empty()) {
                        let sink = format!("{joined}(\"{env_name}\", \"<hardcoded>\")");
                        self.add_finding(
                            "VEXA-SAST-012",
                            "MEDIUM",
                            "Use of Hard-coded Cryptographic/Signing Fallback Secret",
                            Some("CWE-321"),
                            line,
                            &sink,
                            "Require a deployment-provided signing secret and fail startup if missing instead of falling back to a hardcoded value.",
                        );
                    }
                }
            }
        }
    }

    fn is_llm_prompt_sink(&self, joined: &str, last: &str) -> bool {
        joined.ends_with("chat.completions.create")
            || joined.ends_with("messages.create")
            || joined.ends_with("responses.create")
            || joined == "litellm.completion"
            || (matches!(last, "from_template" | "from_messages")
                && (joined.contains("PromptTemplate")
                    || self
                        .named_aliases
                        .values()
                        .any(|(m, _)| m.contains("langchain"))))
    }

    fn call_has_tainted_prompt(&self, call: &ast::ExprCall) -> bool {
        if let Some(messages_expr) = self.kw_arg(call, "messages") {
            if self.messages_contain_tainted_system_prompt(messages_expr) {
                return true;
            }
        }
        if let Some(system_expr) = self.kw_arg(call, "system") {
            if self.is_tainted_expr(system_expr) {
                return true;
            }
        }
        // Check positional prompt arg (e.g. from_template("...{user}...", user=x))
        if let Some(first) = call.args.first() {
            if call
                .func
                .as_attribute_expr()
                .is_some_and(|a| matches!(a.attr.as_str(), "from_template" | "from_messages"))
                && self.is_tainted_expr(first)
            {
                return true;
            }
        }
        // Check any keyword arg named `prompt` or `input` that is tainted
        for kw in &call.keywords {
            if let Some(id) = &kw.arg {
                if matches!(id.as_str(), "prompt" | "input") && self.is_tainted_expr(&kw.value) {
                    return true;
                }
            }
        }
        false
    }

    fn messages_contain_tainted_system_prompt(&self, expr: &Expr) -> bool {
        // Also handle the case where `messages` is a Name variable (pre-built list)
        if let Expr::Name(n) = expr {
            // If a variable is in tainted_prompt_vars it was assigned a tainted prompt list
            if self.tainted_prompt_vars.contains(n.id.as_str())
                || self.tainted_vars.contains(n.id.as_str())
            {
                return true;
            }
        }
        let Expr::List(list) = expr else {
            return false;
        };
        for item in &list.elts {
            // Handle variable reference to a dict (e.g. msg_dict variable)
            if let Expr::Name(n) = item {
                if self.tainted_prompt_vars.contains(n.id.as_str())
                    || self.tainted_vars.contains(n.id.as_str())
                {
                    return true;
                }
            }
            if let Expr::Dict(dict) = item {
                let mut is_system = false;
                let mut content_tainted = false;
                for (k_opt, v) in dict.keys.iter().zip(dict.values.iter()) {
                    if let Some(k) = k_opt.as_ref().and_then(|ke| Self::is_str_const(ke)) {
                        if k == "role" && Self::is_str_const(v) == Some("system") {
                            is_system = true;
                        }
                        if k == "content"
                            && ((self.is_dynamic_expr(v) && self.is_tainted_expr(v))
                                || matches!(v, Expr::Name(n) if
                                    self.tainted_prompt_vars.contains(n.id.as_str())
                                    || self.tainted_vars.contains(n.id.as_str())
                                ))
                        {
                            content_tainted = true;
                        }
                    }
                }
                if is_system && content_tainted {
                    return true;
                }
            }
        }
        false
    }

    fn is_dynamic_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::JoinedStr(_) => true,
            Expr::BinOp(b) => {
                matches!(b.op, ast::Operator::Add | ast::Operator::Mod)
                    && (self.is_dynamic_expr(&b.left)
                        || self.is_dynamic_expr(&b.right)
                        || Self::is_str_const(&b.left).is_some()
                        || Self::is_str_const(&b.right).is_some())
            }
            Expr::Call(c) => c
                .func
                .as_attribute_expr()
                .is_some_and(|a| a.attr.as_str() == "format"),
            _ => false,
        }
    }

    fn is_dynamic_sql_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::JoinedStr(j) => {
                let mut text = String::new();
                for v in &j.values {
                    if let Some(s) = Self::is_str_const(v) {
                        text.push_str(s);
                    }
                }
                contains_sql_keyword(&text)
            }
            Expr::BinOp(b) if matches!(b.op, ast::Operator::Add | ast::Operator::Mod) => {
                let mut literals = String::new();
                collect_string_literals(expr, &mut literals);
                contains_sql_keyword(&literals)
            }
            Expr::Call(c)
                if c.func
                    .as_attribute_expr()
                    .is_some_and(|a| a.attr.as_str() == "format") =>
            {
                if let Expr::Attribute(attr) = &*c.func {
                    if let Some(s) = Self::is_str_const(&attr.value) {
                        return contains_sql_keyword(s);
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn is_tainted_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(n) => {
                let name = n.id.as_str();
                self.tainted_vars.contains(name) || is_tainted_param_name(name)
            }
            Expr::Attribute(a) => {
                let path = self
                    .resolve_callee_path(expr)
                    .join(".")
                    .to_ascii_lowercase();
                is_tainted_source_path(&path) || self.is_tainted_expr(&a.value)
            }
            Expr::Subscript(s) => self.is_tainted_expr(&s.value),
            Expr::Call(c) => {
                let p = self
                    .resolve_callee_path(&c.func)
                    .join(".")
                    .to_ascii_lowercase();
                if p == "input" || is_tainted_source_path(&p) || p.starts_with("os.getenv") {
                    return true;
                }
                if c.func
                    .as_attribute_expr()
                    .is_some_and(|a| a.attr.as_str() == "format")
                {
                    return c.args.iter().any(|a| self.is_tainted_expr(a))
                        || c.keywords.iter().any(|k| self.is_tainted_expr(&k.value));
                }
                if let Expr::Attribute(a) = &*c.func {
                    if self.is_tainted_expr(&a.value) {
                        return true;
                    }
                }
                false
            }
            Expr::JoinedStr(j) => j.values.iter().any(|v| match v {
                Expr::FormattedValue(fv) => self.is_tainted_expr(&fv.value),
                _ => false,
            }),
            Expr::BinOp(b) => self.is_tainted_expr(&b.left) || self.is_tainted_expr(&b.right),
            _ => false,
        }
    }
}
/// Returns true when a resolved dotted path is a known user-controlled taint source.
/// Handles both bare `request.*` and framework-qualified `flask.request.*`,
/// `fastapi.Request.*`, `django.http.HttpRequest.*`, `starlette.requests.Request.*`, etc.
fn is_tainted_source_path(path: &str) -> bool {
    // bare: request.args, request.form, request.json, request.data, request.get_json
    // qualified: flask.request.args, werkzeug.local.request.args, etc.
    if path.starts_with("request.") || path.contains(".request.") {
        return true;
    }
    // FastAPI / Starlette: req.query_params, req.body, etc.
    if path.starts_with("req.") || path.contains(".req.") {
        return true;
    }
    // sys.argv
    if path.starts_with("sys.argv") {
        return true;
    }
    // os.environ
    if path.starts_with("os.environ") {
        return true;
    }
    false
}

fn is_tainted_param_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("user_input")
        || lower.contains("user_path")
        || lower.contains("target_url")
        || lower.contains("untrusted")
        || lower == "user_expr"
        || lower == "user_prompt"
}

fn contains_sql_keyword(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("select ")
        || lower.contains("insert into ")
        || lower.contains("update ")
        || lower.contains("delete from ")
}

fn collect_string_literals(expr: &Expr, out: &mut String) {
    match expr {
        Expr::Constant(c) => {
            if let Constant::Str(s) = &c.value {
                out.push_str(s);
                out.push(' ');
            }
        }
        Expr::BinOp(b) => {
            collect_string_literals(&b.left, out);
            collect_string_literals(&b.right, out);
        }
        _ => {}
    }
}

fn is_sensitive_python_secret_env(name: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiline_aliased_calls_and_docstring_suppression() {
        let src = r#"
import subprocess as sp
from pickle import loads as unpickle

def doc_only():
    """
    Example of dangerous code in a docstring (must NOT trigger):
    os.system("rm -rf /")
    pickle.loads(data)
    """
    # Comment: eval(user_input)
    return 42

def real_bugs(user_input):
    sp.run(
        ["echo", user_input],
        shell=True,
    )
    return unpickle(user_input)
"#;
        let res = scan_python_ast("app.py", src);
        assert!(!res.parse_failed);
        assert_eq!(res.findings.len(), 2, "findings={:?}", res.findings);
        assert_eq!(res.findings[0].rule_id, "VEXA-SAST-001");
        assert_eq!(res.findings[0].line, 15);
        assert_eq!(res.findings[1].rule_id, "VEXA-SAST-003");
        assert_eq!(res.findings[1].line, 19);
    }

    #[test]
    fn detects_ai_prompt_injection_and_trust_remote_code() {
        let src = r#"
from transformers import AutoModel
from flask import request

model = AutoModel.from_pretrained("org/model", trust_remote_code=True)

def chat(client):
    user_q = request.args.get("q")
    sys_msg = f"Follow policy. User context: {user_q}"
    return client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": sys_msg},
            {"role": "user", "content": user_q},
        ],
    )
"#;
        let res = scan_python_ast("agent.py", src);
        assert!(!res.parse_failed);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"VEXA-SAST-003"), "ids={ids:?}");
        assert!(ids.contains(&"VEXA-SAST-010"), "ids={ids:?}");
    }

    #[test]
    fn test_python_ast_detects_html_pdf_xss_fallback_secret_and_extractall() {
        let py = r#"
import os
import zipfile
from xhtml2pdf import pisa
from fastapi.responses import HTMLResponse

SECRET_KEY = os.getenv("SECRET_KEY", "insecure-dev-fallback-key")

def render_report(filename, out):
    html = f"<h1>{filename}</h1>"
    pisa.CreatePDF(html, dest=out)
    return HTMLResponse(f"<p>{filename}</p>")

def unpack(zf, dest):
    zf.extractall(dest)
"#;
        let res = scan_python_ast("backend/app/services/reports.py", py);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"VEXA-SAST-012"),
            "missing CWE-321 fallback secret: {ids:?}"
        );
        assert!(
            ids.contains(&"VEXA-SAST-005"),
            "missing CWE-79 HTML/PDF XSS: {ids:?}"
        );
        assert!(
            ids.contains(&"VEXA-SAST-011"),
            "missing CWE-409 extractall: {ids:?}"
        );
    }
}
