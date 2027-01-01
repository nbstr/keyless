use super::super::parser::parse;
use super::super::writes;
use super::*;

fn collected(text: &str) -> Result<(Vec<String>, Vec<String>, bool), ()> {
    let ast = parse(text).unwrap();
    let names = |_: &str| false;
    let mut p = Program::new(&ast, &names);
    p.collect().map_err(|_| ())?;
    p.taint();
    let mut aliases: Vec<String> = p.aliases.iter().map(|(k, v)| format!("{k}={v}")).collect();
    aliases.sort();
    let mut tainted: Vec<String> = p.tainted.iter().map(|s| (*s).to_owned()).collect();
    tainted.sort();
    Ok((aliases, tainted, p.names_types))
}

#[test]
fn imports_become_aliases() {
    let (aliases, _, _) = collected(
        "import os.path\nimport os.path as p\nfrom a.b import c as d, e\nfrom . import f",
    )
    .unwrap();
    assert_eq!(
        aliases,
        ["d=a.b.c", "e=a.b.e", "f=.f", "os=os", "p=os.path"]
    );
}

#[test]
fn ambiguous_modules_are_refused_by_name_and_package_once_touched() {
    assert!(collected("import subprocess\nsubprocess.run(x)").is_err());
    assert!(collected("import subprocess.x\nsubprocess").is_err());
    assert!(collected("from subprocess import run\nrun(x)").is_err());
    assert!(collected("import subprocess as s\nf = s").is_err());
    assert!(collected("from subprocess import run as r\nr(x)").is_err());
    // Imported and never touched: it runs nothing.
    assert!(collected("import subprocess").is_ok());
    assert!(collected("from subprocess import run\nprint(1)").is_ok());
    assert!(
        collected("from x import subprocess\nsubprocess").is_ok(),
        "x.subprocess is not subprocess"
    );
    assert!(collected("import subprocessx\nsubprocessx").is_ok());
    assert!(collected("from os import *").is_err());
    assert!(ambiguous_module("logging.handlers"));
    assert!(!ambiguous_module(""));
}

#[test]
fn parameters_of_every_kind_are_tainted() {
    let (_, tainted, _) =
        collected("def f(a, /, b, *c, d, **e): pass\ng = lambda h, *i: 0\nasync def j(k): pass")
            .unwrap();
    assert_eq!(tainted, ["a", "b", "c", "d", "e", "h", "i", "k"]);
}

#[test]
fn every_binding_form_taints_from_its_value() {
    let t = "import sys\nv = sys.argv[1]\n";
    for (text, name) in [
        ("a = v", "a"),
        ("a, (b, *c) = v", "c"),
        ("[a] = v", "a"),
        ("a: str = v", "a"),
        ("a += v", "a"),
        ("(a := v)", "a"),
        ("for a in v: pass", "a"),
        ("[0 for a in v]", "a"),
        ("with v as a: pass", "a"),
        ("with v as (a, b): pass", "b"),
    ] {
        let (_, tainted, _) = collected(&format!("{t}{text}")).unwrap();
        assert!(tainted.contains(&name.to_owned()), "{text}: {tainted:?}");
    }
    let (_, tainted, _) = collected(&format!("{t}a: str\na.b = v\na[0] = v")).unwrap();
    assert_eq!(
        tainted,
        ["v"],
        "attribute and subscript targets bind no name"
    );
}

#[test]
fn taint_spreads_eight_rounds_against_the_binding_order() {
    let reversed = |n: usize| {
        let mut s = "import sys\n".to_owned();
        for i in (0..n).rev() {
            s += &format!("a{} = a{i}\n", i + 1);
        }
        s + "a0 = sys.argv[1]\n"
    };
    // Bound last-to-first, the chain gains one link a round: `a0` in the
    // first, `a7` in the eighth, and `a8` never.
    let (_, tainted, _) = collected(&reversed(9)).unwrap();
    assert!(tainted.contains(&"a7".to_owned()), "{tainted:?}");
    assert!(!tainted.contains(&"a8".to_owned()), "{tainted:?}");
}

#[test]
fn a_name_type_anywhere_is_noted() {
    assert!(collected("type(x)").unwrap().2);
    assert!(collected("type = 1").unwrap().2);
    assert!(
        !collected("type X = int").unwrap().2,
        "the soft keyword is no name"
    );
}

#[test]
fn writes_needs_a_hit_or_a_move_with_a_write() {
    assert!(!writes("import os\nos.chdir('/')", &|_| false));
    assert!(writes("import os\nos.chdir('/')\nos.remove('/x')", &|_| {
        false
    }));
    assert!(!writes("import os\nos.remove('/x')", &|_| false));
}
