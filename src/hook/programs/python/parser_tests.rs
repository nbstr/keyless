use super::*;

fn ok(text: &str) -> bool {
    parse(text).is_ok()
}

#[test]
fn compile_time_errors_still_parse() {
    for text in [
        "return 1",
        "nonlocal x",
        "await x",
        "*a = 1",
        "x = *a",
        "def f(a, a): pass",
        "f(a=1, a=2)",
        "yield",
        "break",
        "__debug__ = 1",
        "async with a: pass",
    ] {
        assert!(ok(text), "{text}");
    }
}

#[test]
fn leading_future_imports_are_checked() {
    assert!(!ok("from __future__ import braces"));
    assert!(!ok("from __future__ import nope"));
    assert!(!ok("from __future__ import *"));
    assert!(!ok("\"\"\"doc\"\"\"\nfrom __future__ import braces"));
    assert!(ok("from __future__ import annotations"));
    assert!(
        ok("x = 1\nfrom __future__ import braces"),
        "only the head is checked"
    );
    assert!(ok("def f():\n  from __future__ import braces"));
    assert!(
        !ok("x = 1\nfrom __future__ import barry_as_FLUFL"),
        "declined: it changes the grammar"
    );
}

#[test]
fn assignment_targets() {
    for good in [
        "a, *b = c",
        "() = x",
        "[] = x",
        "(a) = 1",
        "a.b, c[0] = 1, 2",
        "x = y = 1",
        "a, = b",
    ] {
        assert!(ok(good), "{good}");
    }
    for bad in [
        "f() = 1",
        "None = 1",
        "a + b = 1",
        "[x for x in y] = 1",
        "x if y else z = 1",
        "'a' = 1",
        "(x := 1) = 2",
        "x = 1 if y else z = 2",
        "yield = 1",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn augmented_and_annotated_targets_are_single() {
    assert!(ok("(a) += 1"));
    assert!(ok("a.b += 1"));
    assert!(!ok("a, b += 1"));
    assert!(!ok("[a] += 1"));
    assert!(!ok("f() += 1"));
    assert!(ok("(x): int"));
    assert!(ok("a[0]: int = 1"));
    assert!(!ok("(a, b): int"));
    assert!(!ok("[a]: int"));
}

#[test]
fn deletion_targets_are_never_starred() {
    assert!(ok("del (a), [b]"));
    assert!(ok("del ()"));
    assert!(!ok("del *a"));
    assert!(!ok("del f()"));
    assert!(!ok("del (a, *b)"));
}

#[test]
fn the_walrus_is_parenthesized_where_the_grammar_says() {
    for good in [
        "(x := 1)",
        "f(x := 1)",
        "{x := 1}",
        "a[x := 1]",
        "[y := 1, 2]",
        "@x := f\ndef g(): pass",
    ] {
        assert!(ok(good), "{good}");
    }
    for bad in [
        "x := 1",
        "x = y := 1",
        "{a: x := 1}",
        "lambda: x := 1",
        "def f(a=x:=1): pass",
        "a[x := 1:2]",
        "f(a.b := 1)",
    ] {
        assert!(!ok(bad), "{bad}");
    }
    assert!(ok("a[(x := 1):2]"));
}

#[test]
fn starred_expressions() {
    assert!(ok("*a"));
    assert!(ok("print(*a)"));
    assert!(ok("a[*b]"));
    assert!(ok("for x in *a, b: pass"));
    assert!(!ok("(*a)"));
    assert!(!ok("[*a for a in b]"));
    assert!(!ok("{**d for x in y}"));
}

#[test]
fn call_arguments_keep_their_order_rules() {
    assert!(ok("f(*a, b=1, *c)"));
    assert!(ok("f(**a, b=1)"));
    assert!(ok("f(x for x in y)"));
    for bad in [
        "f(a=1, b)",
        "f(**a, b)",
        "f(**a, *b)",
        "f(a.b=1)",
        "f(True=1)",
        "f(x for x in y, 1)",
        "f(1, x for x in y)",
        "f(x for x in y,)",
        "f(,)",
        "f(yield)",
        "class A(x for x in y): pass",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn parameter_lists() {
    for good in [
        "def f(a, /, b=1, *c, d, **e): pass",
        "def f(a, *, b=1, c): pass",
        "def f(*a: *Ts): pass",
        "def f(**k,): pass",
        "def f(a,): pass",
        "lambda a, /, b=1, *c, d, **e: 0",
        "lambda: 0",
        "lambda a,: 0",
    ] {
        assert!(ok(good), "{good}");
    }
    for bad in [
        "def f(*): pass",
        "def f(*, **k): pass",
        "def f(a=1, b): pass",
        "def f(a=1, /, b): pass",
        "def f(/): pass",
        "def f(a, /, /): pass",
        "def f(*a, /): pass",
        "def f(**k, a): pass",
        "def f(*a=1): pass",
        "def f(*,): pass",
        "def f(a: *Ts): pass",
        "lambda *: 0",
        "lambda x: int: 0",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn with_tries_parenthesized_items_first() {
    assert!(ok("with (a, b): pass"));
    assert!(ok("with (a, b) as c: pass"));
    assert!(ok("with (a as b, c as d,): pass"));
    assert!(ok("with (yield x): pass"));
    assert!(!ok("with a as f(): pass"));
    assert!(!ok("with a, : pass"));
}

#[test]
fn try_handlers() {
    assert!(ok("try:\n  pass\nexcept A, B:\n  pass"));
    assert!(ok("try:\n  pass\nexcept* A, B:\n  pass"));
    assert!(ok("try:\n  pass\nexcept A,:\n  pass"));
    assert!(!ok("try:\n  pass\nexcept A, B as e:\n  pass"));
    assert!(!ok("try:\n  pass\nexcept*:\n  pass"));
    assert!(!ok("try:\n  pass\nexcept A:\n  pass\nexcept* B:\n  pass"));
    assert!(!ok("try:\n  pass"));
    assert!(!ok("try:\n  pass\nelse:\n  pass"));
    assert!(ok("try:\n  pass\nfinally:\n  pass"));
}

#[test]
fn soft_keywords_are_names_unless_the_statement_fits() {
    assert!(ok("match = 1"));
    assert!(ok("match(x)"));
    assert!(ok("match[x]: int"));
    assert!(ok("type = 1"));
    assert!(ok("type(x)"));
    assert!(ok("type X = int"));
    assert!(ok("type X[*Ts, **P] = int"));
    assert!(!ok("type x[0] = 1"));
    assert!(
        !ok("type x[y][z] = 1"),
        "a failed alias restarts the line, not its middle"
    );
    assert!(!ok("match x:\n  pass"));
}

#[test]
fn match_patterns() {
    for good in [
        "match x:\n  case a.b(c, d=1): pass",
        "match x:\n  case {**r,}: pass",
        "match x:\n  case [*_, *b]: pass",
        "match x:\n  case 1+2j | -1-2j | -1: pass",
        "match x:\n  case f\"a\": pass",
        "match x:\n  case x if y: pass",
        "match x:\n  case *a, b: pass",
        "match x:\n  case {None: x, \"a\": y, a.b: z}: pass",
        "match *a, b:\n  case _: pass",
        "match x := 1:\n  case _: pass",
    ] {
        assert!(ok(good), "{good}");
    }
    for bad in [
        "match x:\n  case _.y: pass",
        "match x:\n  case _(): pass",
        "match x:\n  case {**_}: pass",
        "match x:\n  case 1j+2j: pass",
        "match x:\n  case 1+2: pass",
        "match x:\n  case a as _: pass",
        "match x:\n  case *a: pass",
        "match x:\n  case (*a): pass",
        "match x:\n  case {a: x}: pass",
        "match x:\n  case A(x=1, 2): pass",
        "match *a:\n  case _: pass",
        "match x:\n  case a=1: pass",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn string_concatenation_rules() {
    assert!(ok("'a' u'b' f'c'"));
    assert!(ok("b'a' B'b'"));
    assert!(ok("t'a' t'b'"));
    assert!(!ok("'a' b'b'"));
    assert!(!ok("f'{x}' b'y'"));
    assert!(!ok("t'a' 'b'"));
    assert!(!ok("t'a' f'b'"));
}

#[test]
fn blocks_and_lines() {
    assert!(!ok("if x: if y: pass"));
    assert!(!ok("x = 1;;"));
    assert!(ok("x = 1;"));
    assert!(!ok(";"));
    assert!(!ok("  x"));
    assert!(!ok("if x:\npass"));
    assert!(!ok("@dec\nx = 1"));
    assert!(!ok("print 'x'"));
    assert!(ok("print >>f, x"));
}

#[test]
fn deep_nesting_is_refused_without_overflowing() {
    let parens = |n: usize| format!("{}x{}", "(".repeat(n), ")".repeat(n));
    assert!(ok(&parens(199)));
    assert!(!ok(&parens(201)));
    assert!(ok(&format!("{}x", "-".repeat(250))));
    assert!(
        !ok(&format!("{}x", "-".repeat(5000))),
        "past MAX_DEPTH: does not parse"
    );
    assert!(!ok(&format!("{}x", "not ".repeat(5000))));
    assert!(!ok(&format!("{}x", "lambda: ".repeat(5000))));
    assert!(!ok(&format!("x{}", "**x".repeat(5000))));
    let elifs: String = std::iter::once("if x:\n  pass\n".to_owned())
        .chain((0..5000).map(|_| "elif x:\n  pass\n".to_owned()))
        .collect();
    assert!(!ok(&elifs));
    assert!(
        ok(&format!("x{}", ".y".repeat(20000))),
        "a long chain is a loop, not recursion"
    );
    assert!(ok(&format!("x{}", "+x".repeat(20000))));
}

#[test]
fn backtracking_leaves_no_orphan_nodes() {
    let ast = parse("with (a, b) as c: pass").unwrap();
    let names = ast
        .exprs
        .iter()
        .filter(|e| matches!(e, Expr::Name { .. }))
        .count();
    assert_eq!(names, 3, "a, b, c once each: {:?}", ast.exprs);
    let ast = parse("type(x)").unwrap();
    assert_eq!(ast.exprs.len(), 3);
}
