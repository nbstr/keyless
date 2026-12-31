use super::super::parser::parse;
use super::super::writes;
use super::*;

fn names_in_order(text: &str) -> Vec<String> {
    let ast = parse(text).unwrap();
    let mut out = Vec::new();
    let _: ControlFlow<()> = walk(&ast, module(&ast), |node| {
        if let Node::Expr(e) = node
            && let Expr::Name { id, .. } = ast.expr(e)
        {
            out.push(id.clone());
        }
        ControlFlow::Continue(())
    });
    out
}

#[test]
fn the_walk_is_breadth_first_in_field_order() {
    assert_eq!(names_in_order("f(a, k=b)\nc"), ["c", "f", "a", "b"]);
    assert_eq!(
        names_in_order("f(k=b)\ng(a)"),
        ["f", "g", "a", "b"],
        "a keyword's value is one level down"
    );
    assert_eq!(
        names_in_order("x = lambda p=d: e"),
        ["x", "e", "d"],
        "defaults sit under `arguments`"
    );
    assert_eq!(
        names_in_order("{k: v, **m}"),
        ["k", "v", "m"],
        "dict keys, then values"
    );
    assert_eq!(names_in_order("def f(a: t1) -> r:\n  b"), ["r", "b", "t1"]);
}

#[test]
fn a_later_breadth_first_import_wins_the_alias() {
    // Source order would leave `m` as `os`; `ast.walk` reaches the nested
    // import last, so `m` is `shutil`, and `m.sep` is a judged module's value.
    let text = "def f():\n    import shutil as m\nimport os as m\nm.sep";
    assert!(writes(text, &|_| false));
    assert!(!writes(
        "import shutil as m\nimport os as m\nm.sep",
        &|_| false
    ));
}
