use super::super::writes;
use super::*;

const P: &str = "~/.claude/settings.json";

fn w(text: &str) -> bool {
    writes(text, &|v: &str| v == P || v == "~/.claude")
}

#[test]
fn openers_write_by_mode() {
    for mode in ["'w'", "'a'", "'x'", "'r+'", "'W'.lower()", "m", "*m"] {
        assert!(w(&format!("open('{P}', {mode})")), "{mode}");
    }
    for mode in ["'r'", "'rb'", "'rt'", "'W'"] {
        assert!(!w(&format!("open('{P}', {mode})")), "{mode}");
    }
    assert!(!w(&format!("open('{P}')")), "no mode reads");
    assert!(!w("open('/tmp/x', 'w')"), "a constant elsewhere");
    assert!(
        w("import sys\nopen(sys.argv[1], 'w')"),
        "a target that is not a constant"
    );
    assert!(w("open(mode='w')"), "no target at all");
    assert!(w(&format!("open(file='{P}', mode='w')")));
    assert!(!w(&format!("open('{P}', mode='r')")));
    assert!(
        !w("open('/tmp/x', **kw)"),
        "an unknown mode writes a constant that is elsewhere"
    );
    assert!(w("open(*a)"));
    assert!(
        w(&format!("open('{P}', **kw)")),
        "an unknown mode writes the path"
    );
}

#[test]
fn os_open_reads_only_with_read_flags() {
    for flags in [
        "0",
        "0.0",
        "False",
        "0j",
        "os.O_RDONLY",
        "os.O_RDONLY | os.O_CLOEXEC",
        "os.O_NOFOLLOW",
    ] {
        assert!(
            !w(&format!("import os\nos.open('{P}', {flags})")),
            "{flags}"
        );
    }
    for flags in [
        "1",
        "os.O_WRONLY",
        "os.O_RDONLY | 1",
        "flags",
        "O_RDONLY",
        "*f",
        "os.O_RDONLY | os.O_CREAT",
    ] {
        assert!(w(&format!("import os\nos.open('{P}', {flags})")), "{flags}");
    }
    assert!(w(&format!("import os\nos.open('{P}')")), "no flags");
    assert!(!w("import os\nos.open('/tmp/x', os.O_WRONLY)"));
}

#[test]
fn module_writers_by_argument() {
    assert!(w(&format!("import os\nos.remove('{P}')")));
    assert!(!w("import os\nos.remove('/tmp/x')"));
    assert!(w(&format!("import os\nos.replace('/tmp/x', '{P}')")));
    assert!(
        w(&format!("import os\nos.replace('{P}', '/tmp/x')")),
        "the source is taken away"
    );
    assert!(
        !w(&format!("import shutil\nshutil.copy('{P}', '/tmp/x')")),
        "the source is only read"
    );
    assert!(w(&format!("import shutil\nshutil.copy('/tmp/x', '{P}')")));
    assert!(
        w("import os\nos.frob('/tmp/x')"),
        "an unlisted os call with arguments"
    );
    assert!(!w("import os\nos.frob()"));
    assert!(!w(&format!("import os\nos.path.exists('{P}')")));
}

#[test]
fn chdir_beside_any_write() {
    assert!(w("import os\nos.chdir('/')\nopen('/tmp/x', 'w')"));
    assert!(!w("import os\nos.chdir('/')\nopen('/tmp/x')"));
    assert!(!w("import os\nos.chdir('/')"));
}

#[test]
fn methods_on_a_value() {
    assert!(w(&format!(
        "from pathlib import Path\nPath('{P}').write_text('x')"
    )));
    assert!(!w(
        "from pathlib import Path\nPath('/tmp/x').write_text('x')"
    ));
    assert!(w(&format!("p = '/tmp/x'\np.rename('{P}')")));
    assert!(
        w(&format!("p = '{P}'\np.replace('/tmp/y')")),
        "Path.replace: one argument"
    );
    assert!(
        !w(&format!("p = '{P}'\np.replace('a', 'b')")),
        "str.replace: two"
    );
    assert!(
        w(&format!("p = '{P}'\np.replace('a', 'b')\ntype(p)")),
        "unless a type is asked for"
    );
    assert!(w(&format!("p = '/tmp/x'\np.link_to('{P}')")));
    assert!(w(&format!(
        "from pathlib import Path\nPath('{P}').open('w')"
    )));
    assert!(!w(&format!("from pathlib import Path\nPath('{P}').open()")));
    assert!(
        w(&format!("p = '{P}'\np.frobnicate()")),
        "the path handed to an unknown method"
    );
    assert!(!w(&format!("p = '{P}'\np.read_text()")));
}

#[test]
fn the_path_handed_to_an_unknown_consumer() {
    assert!(w(&format!("bar('{P}')")));
    assert!(!w(&format!("print('{P}')")));
    assert!(
        !w(&format!("def bar(x):\n  pass\nbar('{P}')")),
        "a local function"
    );
    assert!(!w(&format!("class bar:\n  pass\nbar('{P}')")));
    assert!(w(&format!("def bar(x):\n  pass\no.bar('{P}')")));
}

#[test]
fn ambiguities() {
    for text in [
        "eval('1')",
        "getattr(o, 'x')",
        "import os\nos.system('x')",
        "import os\nos.execv('x', [])",
        "import os\nos.posix_spawn('x')",
        "x.__class__",
        "import os\nf = os",
        "import shutil\nf = shutil.copy",
        "import os\nmatch x:\n  case os.path: pass",
        "import os\nos.remove",
    ] {
        assert!(w(text), "{text}");
    }
    for text in [
        "x.__name__",
        "import os\nx = os.sep",
        "import os\nx = os.path.sep",
        "import os\nx = os.O_RDONLY",
        "import os\nx = os.environ",
        "from pathlib import Path\nx = Path",
    ] {
        assert!(!w(text), "{text}");
    }
}

#[test]
fn arg_finds_by_keyword_position_or_star() {
    let ast = super::super::parser::parse("f(a, *b, c, k=d, **e)\nf(a)\nf(a, b)\nf(*a)\nf(a, **e)")
        .unwrap();
    let calls: Vec<&Expr> = ast
        .exprs
        .iter()
        .filter(|e| matches!(e, Expr::Call { .. }))
        .collect();
    let starred = |e: E| matches!(ast.expr(e), Expr::Starred(_));
    assert!(matches!(arg(calls[0], starred, 0, "x"), Arg::Expr(_)));
    assert!(
        matches!(arg(calls[0], starred, 1, "x"), Arg::Unknown),
        "a star at or before the index"
    );
    assert!(matches!(arg(calls[0], starred, 2, "x"), Arg::Unknown));
    assert!(
        matches!(arg(calls[0], starred, 9, "k"), Arg::Expr(_)),
        "a keyword wins"
    );
    assert!(matches!(arg(calls[1], starred, 1, "x"), Arg::Missing));
    assert!(matches!(arg(calls[2], starred, 1, "x"), Arg::Expr(_)));
    assert!(matches!(arg(calls[3], starred, 0, "x"), Arg::Unknown));
    assert!(
        matches!(arg(calls[4], starred, 1, "x"), Arg::Unknown),
        "a ** alone"
    );
}
