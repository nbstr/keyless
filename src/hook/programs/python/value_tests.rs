use super::super::ast::Stmt;
use super::super::parser::parse;
use super::*;

/// The last statement's expression, evaluated and judged against `protected`.
fn with<R>(text: &str, protected: &str, f: impl FnOnce(&Program<'_>, E) -> R) -> R {
    let ast = parse(text).unwrap();
    let names = |v: &str| v == protected;
    let mut p = Program::new(&ast, &names);
    assert!(p.collect().is_ok());
    p.taint();
    let Some(Stmt::Simple(v)) = ast.body.last() else {
        panic!("{text}")
    };
    f(&p, v[0])
}

fn value(text: &str) -> Option<String> {
    with(text, "", |p, e| p.value(e, 0))
}

fn naming(text: &str, protected: &str) -> bool {
    with(text, protected, |p, e| p.naming(Some(e), 0))
}

#[test]
fn constants_and_fstrings() {
    assert_eq!(value("'a'"), Some("a".into()));
    assert_eq!(value("b'a'"), None);
    assert_eq!(value("1"), None);
    assert_eq!(value("d = '/t'\nf'{d}/x'"), Some("/t/x".into()));
    assert_eq!(value("d = '/t'\nf'{d!s}/x'"), Some("/t/x".into()));
    assert_eq!(value("d = '/t'\nf'{d!r}/x'"), None);
    assert_eq!(value("d = '/t'\nf'{d!a}'"), None);
    assert_eq!(value("d = '/t'\nf'{d:>3}'"), None);
    assert_eq!(
        value("d = '/t'\nf'{d:}'"),
        None,
        "an empty spec is still a spec"
    );
    assert_eq!(value("d = '/t'\nf'{d=}'"), None, "debug means !r");
    assert_eq!(
        value("d = '/t'\nf'{d=!s}'"),
        Some("d=/t".into()),
        "the debug text is literal text"
    );
    assert_eq!(value("f''"), Some(String::new()));
}

#[test]
fn add_concatenates_and_div_joins() {
    assert_eq!(value("'/a' + '/b'"), Some("/a/b".into()));
    assert_eq!(value("'/a/' / 'b'"), Some("/a/b".into()));
    assert_eq!(
        value("'/a' / '/b'"),
        Some("/b".into()),
        "an absolute right side wins"
    );
    assert_eq!(value("'/a' * 'b'"), None);
    assert_eq!(value("'/a' - 'b'"), None);
    assert_eq!(join("/a///", "b"), "/a/b");
}

#[test]
fn a_name_has_a_value_only_when_bound_once() {
    assert_eq!(value("d = '/t'\nd"), Some("/t".into()));
    assert_eq!(value("d = '/t'\nd = '/u'\nd"), None);
    assert_eq!(value("d = '/t'\nd += 'x'\nd"), None);
    assert_eq!(value("d"), None);
}

#[test]
fn values_stop_at_depth_eight() {
    let chain = |n: usize| {
        let mut s = "a0 = 'x'\n".to_owned();
        for i in 0..n {
            s += &format!("a{} = a{i}\n", i + 1);
        }
        s + &format!("a{n}")
    };
    assert_eq!(value(&chain(7)), Some("x".into()));
    assert_eq!(value(&chain(8)), None);
}

#[test]
fn calls_with_a_known_result() {
    assert_eq!(
        value("from pathlib import Path\nPath.home()"),
        Some("~".into())
    );
    assert_eq!(value("import os\nos.getcwd()"), Some(".".into()));
    assert_eq!(
        value("from pathlib import Path\nPath.cwd()"),
        Some(".".into())
    );
    assert_eq!(
        value("import os\nos.path.join('/a', 'b', '/c', 'd')"),
        Some("/c/d".into())
    );
    assert_eq!(value("import os\nos.path.join()"), None);
    assert_eq!(value("import os\nos.path.join('/a', k='b')"), None);
    assert_eq!(value("import os\nos.path.join('/a', x)"), None);
    assert_eq!(value("str('/a')"), Some("/a".into()));
    assert_eq!(
        value("import os\nos.path.dirname('/a/b')"),
        Some("/a".into())
    );
    assert_eq!(
        value("import os\nos.path.dirname('/a//b//')"),
        Some("/a//b".into())
    );
    assert_eq!(value("import os\nos.path.dirname('/a', 1)"), None);
    assert_eq!(value("'/a'.expanduser()"), Some("/a".into()));
    assert_eq!(value("'/a'.resolve(1)"), None);
    assert_eq!(value("'/a'.joinpath('b', 'c')"), Some("/a/b/c".into()));
    assert_eq!(value("'/a'.joinpath()"), None);
    assert_eq!(
        value("import os\nos.path.expanduser.resolve()"),
        None,
        "module-rooted: not a method"
    );
    assert_eq!(value("Path('/a')"), None, "unimported: not pathlib's");
}

#[test]
fn naming_follows_where_a_value_comes_from() {
    assert!(naming("'/p'", "/p"));
    assert!(!naming("'/q'", "/p"));
    assert!(naming("import sys\nsys.argv[1]", "/p"));
    assert!(naming("import os\nos.environ['X']", "/p"));
    assert!(naming("import os\nos.getenv('X')", "/p"));
    assert!(naming("import os\nos.environ.get('X')", "/p"));
    assert!(naming("sys.argv", "/p"), "sys needs no import");
    assert!(naming("def f(q):\n  pass\nq", "/p"), "a parameter");
    assert!(!naming("q", "/p"));
}

#[test]
fn naming_looks_through_containers_and_transparent_calls() {
    let t = "import sys\nfrom pathlib import Path\nx = sys.argv[1]\n";
    for yes in [
        "x.parent",
        "x.parents",
        "[x]",
        "(x,)",
        "{x}",
        "y or x",
        "a if x else b",
        "x + 'a'",
        "x[0]",
        "f'{x}'",
        "os.path.dirname(x)",
        "str(x)",
        "x.resolve()",
        "Path(x).glob('*')",
        "'a'.format(x)",
    ] {
        assert!(naming(&format!("{t}{yes}"), "/p"), "{yes}");
    }
    for no in [
        "x.name",
        "-x",
        "x == 1",
        "{x: 1}",
        "lambda: x",
        "(y := x)",
        "[y for y in x]",
        "len(x)",
        "x.strip()",
        "t'{x}'",
    ] {
        assert!(!naming(&format!("{t}{no}"), "/p"), "{no}");
    }
    assert!(!naming(&format!("import os\n{t}os.frob(x)"), "/p"));
}

#[test]
fn naming_stops_at_depth_twelve() {
    let nest = |n: usize| {
        format!(
            "import sys\nx = sys.argv[1]\n{}x{}",
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    assert!(naming(&nest(12), "/p"));
    assert!(!naming(&nest(13), "/p"));
}

#[test]
fn dotted_and_module_rooted() {
    with("import os.path as p\np.join", "", |prog, e| {
        assert_eq!(prog.dotted(e).as_deref(), Some("os.path.join"));
        assert!(prog.module_rooted(e));
    });
    with("x.y.z", "", |prog, e| {
        assert_eq!(prog.dotted(e).as_deref(), Some("x.y.z"));
        assert!(!prog.module_rooted(e));
    });
    with("f().y", "", |prog, e| assert_eq!(prog.dotted(e), None));
}
