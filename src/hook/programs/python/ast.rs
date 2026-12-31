//! The tree: Python's `ast` nodes, reduced to what the analysis tells apart.
//!
//! Expressions live in one arena and are named by index ([`E`]), which is what
//! Python's `id(node)` is to `_collect`: the identity `chained` and `called`
//! remember. An arena also drops without recursion, so a 20 000-link attribute
//! chain, which CPython parses, cannot exhaust the stack on the way out.
//!
//! Nodes the analysis never distinguishes share [`Expr::Other`], which keeps
//! their children in `ast.iter_child_nodes` order: `UnaryOp`, `Compare`,
//! `Await`, `Yield`, `YieldFrom`, `Dict` (keys, then values), `Slice`,
//! `TemplateStr` and `Interpolation`. Every node that binds a name, imports one
//! or defines one keeps its own shape, and so does every intermediate node
//! (`arguments`, `keyword`, `comprehension`, …) whose depth decides where its
//! children fall in the breadth-first order of `ast.walk` (see [`super::walk`]).

/// An expression's index in [`Ast::exprs`].
pub type E = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ctx {
    Load,
    Store,
    Del,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Const {
    Str(String),
    Bytes,
    /// An int, float or complex literal, and whether it `== 0`.
    Num {
        zero: bool,
    },
    True,
    False,
    None,
    Ellipsis,
}

/// The binary operators `_value` evaluates; every other is `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Div,
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    BoolOp(Vec<E>),
    NamedExpr {
        target: E,
        value: E,
    },
    BinOp {
        left: E,
        op: Op,
        right: E,
    },
    Lambda {
        args: Box<Arguments>,
        body: E,
    },
    IfExp {
        test: E,
        body: E,
        orelse: E,
    },
    List(Vec<E>),
    Tuple(Vec<E>),
    Set(Vec<E>),
    /// `ListComp`, `SetComp`, `GeneratorExp` (one element) and `DictComp` (key
    /// and value).
    Comp {
        elts: Vec<E>,
        generators: Vec<Comprehension>,
    },
    Call {
        func: E,
        args: Vec<E>,
        keywords: Vec<Keyword>,
    },
    FormattedValue {
        value: E,
        conversion: i32,
        spec: Option<E>,
    },
    JoinedStr(Vec<E>),
    Constant(Const),
    Attribute {
        value: E,
        attr: String,
    },
    Subscript {
        value: E,
        slice: E,
    },
    Starred(E),
    Name {
        id: String,
        ctx: Ctx,
    },
    Other(Vec<E>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Keyword {
    /// `None` for `**value`.
    pub arg: Option<String>,
    pub value: E,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Comprehension {
    pub target: E,
    pub iter: E,
    pub ifs: Vec<E>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Arg {
    pub name: String,
    pub annotation: Option<E>,
}

/// A parameter list; `kw_defaults` runs beside `kwonly`, `None` where a
/// keyword-only parameter has no default.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Arguments {
    pub posonly: Vec<Arg>,
    pub args: Vec<Arg>,
    pub vararg: Option<Arg>,
    pub kwonly: Vec<Arg>,
    pub kw_defaults: Vec<Option<E>>,
    pub kwarg: Option<Arg>,
    pub defaults: Vec<E>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Alias {
    pub name: String,
    pub asname: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WithItem {
    pub expr: E,
    pub vars: Option<E>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Handler {
    pub typ: Option<E>,
    pub body: Vec<Stmt>,
}

/// A `case`: the pattern's expressions (values, class names, mapping keys —
/// none of which binds or imports anything), the guard and the body.
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub pattern: Vec<E>,
    pub guard: Option<E>,
    pub body: Vec<Stmt>,
}

/// A PEP 695 type parameter: its bound and default, where given.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeParam {
    pub exprs: Vec<E>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    /// `def` and `async def`.
    Def {
        name: String,
        args: Arguments,
        body: Vec<Stmt>,
        decorators: Vec<E>,
        returns: Option<E>,
        type_params: Vec<TypeParam>,
    },
    Class {
        name: String,
        bases: Vec<E>,
        keywords: Vec<Keyword>,
        body: Vec<Stmt>,
        decorators: Vec<E>,
        type_params: Vec<TypeParam>,
    },
    Assign {
        targets: Vec<E>,
        value: E,
    },
    AugAssign {
        target: E,
        value: E,
    },
    AnnAssign {
        target: E,
        annotation: E,
        value: Option<E>,
    },
    /// `for` and `async for`.
    For {
        target: E,
        iter: E,
        body: Vec<Stmt>,
        orelse: Vec<Stmt>,
    },
    /// `if` and `while`.
    Cond {
        test: E,
        body: Vec<Stmt>,
        orelse: Vec<Stmt>,
    },
    /// `with` and `async with`.
    With {
        items: Vec<WithItem>,
        body: Vec<Stmt>,
    },
    Match {
        subject: E,
        cases: Vec<Case>,
    },
    /// `try`, with `except` or `except*` handlers.
    Try {
        body: Vec<Stmt>,
        handlers: Vec<Handler>,
        orelse: Vec<Stmt>,
        finalbody: Vec<Stmt>,
    },
    Import(Vec<Alias>),
    ImportFrom {
        module: Option<String>,
        names: Vec<Alias>,
        level: u32,
    },
    TypeAlias {
        name: E,
        type_params: Vec<TypeParam>,
        value: E,
    },
    /// `Expr`, `Return`, `Delete`, `Raise`, `Assert`, and the statements with
    /// no expression at all (`pass`, `global`, …).
    Simple(Vec<E>),
}

/// A parsed module.
#[derive(Debug, Default)]
pub struct Ast {
    pub exprs: Vec<Expr>,
    pub body: Vec<Stmt>,
}

static MISSING: Expr = Expr::Other(Vec::new());

impl Ast {
    /// The expression `e` names. Every index the parser hands out is in the
    /// arena; the fallback exists so a lookup cannot panic.
    #[must_use]
    pub fn expr(&self, e: E) -> &Expr {
        usize::try_from(e)
            .ok()
            .and_then(|i| self.exprs.get(i))
            .unwrap_or(&MISSING)
    }
}
