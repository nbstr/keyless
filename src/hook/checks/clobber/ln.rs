//! Where `ln` puts its links, and whether one would point at itself: the three
//! shapes `ln SRC DEST`, `ln SRC… DIR`, `ln -t DIR SRC…`, and `ln SRC` alone,
//! with clustered short flags, `--force`, `-t`/`--target-directory`, `-S`
//! taking a value and `--` ending the options. This is
//! `hooks/keyless_hooks/ln_operands.py`.

use crate::hook::pyos::{
    Host, Raised, basename, dirname, expanduser, isabs, isdir, join, normpath, realpath, to_path,
};
use crate::hook::secretpaths::resolve;
use crate::hook::shell::text::sub;
use crate::hook::shell::{unquote, words};

const LN_VALUED: &[&str] = &["-t", "-S", "--target-directory", "--suffix"];

/// `ln_args`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LnArgs {
    pub pos: Vec<String>,
    pub force: bool,
    pub symbolic: bool,
    pub no_deref: bool,
    pub target_dir: Option<String>,
}

pub(super) fn ln_args(rest: &str) -> LnArgs {
    let mut out = LnArgs::default();
    let toks: Vec<&str> = words(rest)
        .into_iter()
        .map(|(a, b)| sub(rest, a, b))
        .collect();
    let mut i = 0;
    let mut after_dashdash = false;
    while let Some(&tok) = toks.get(i) {
        i += 1;
        if after_dashdash || !tok.starts_with('-') || tok == "-" {
            out.pos.push(unquote(tok).to_owned());
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            continue;
        }
        if tok.starts_with("--") {
            let (name, value) = tok.split_once('=').unwrap_or((tok, ""));
            match name {
                "--force" => out.force = true,
                "--symbolic" => out.symbolic = true,
                "--no-dereference" | "--no-target-directory" => out.no_deref = true,
                "--target-directory" => {
                    if !value.is_empty() {
                        out.target_dir = Some(unquote(value).to_owned());
                    } else if let Some(&next) = toks.get(i) {
                        out.target_dir = Some(unquote(next).to_owned());
                        i += 1;
                    }
                }
                _ if LN_VALUED.contains(&name) && value.is_empty() => i += 1,
                _ => {}
            }
            continue;
        }
        for (k, letter) in tok.char_indices().skip(1) {
            match letter {
                'f' => out.force = true,
                's' => out.symbolic = true,
                'n' | 'h' | 'T' => out.no_deref = true,
                't' | 'S' => {
                    let mut value = tok.get(k + 1..).unwrap_or_default().to_owned();
                    if value.is_empty()
                        && let Some(&next) = toks.get(i)
                    {
                        value = unquote(next).to_owned();
                        i += 1;
                    }
                    if letter == 't' {
                        out.target_dir = Some(value);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    out
}

fn base_of(src: &str) -> &str {
    basename(src.trim_end_matches('/'))
}

/// `os.path.islink`.
fn islink(p: &str) -> bool {
    to_path(p).is_some_and(|path| path.is_symlink())
}

/// `ln_pairs`: (source as written, absolute destination) for one working
/// directory.
pub(super) fn ln_pairs(
    args: &LnArgs,
    cwd: &str,
    host: &Host,
) -> Result<Vec<(String, String)>, Raised> {
    if let Some(dir) = &args.target_dir {
        let Some(base) = resolve(dir, cwd, host)?.filter(|b| !b.is_empty()) else {
            return Ok(Vec::new());
        };
        return Ok(args
            .pos
            .iter()
            .map(|src| (src.clone(), join(&base, &[base_of(src)])))
            .collect());
    }
    let Some((last, srcs)) = args.pos.split_last() else {
        return Ok(Vec::new());
    };
    if srcs.is_empty() {
        return Ok(vec![(last.clone(), join(cwd, &[base_of(last)]))]);
    }
    let Some(dest) = resolve(last, cwd, host)?.filter(|d| !d.is_empty()) else {
        return Ok(Vec::new());
    };
    let into_dir = srcs.len() > 1 || (isdir(&dest) && !(args.no_deref && islink(&dest)));
    if into_dir {
        return Ok(srcs
            .iter()
            .map(|src| (src.clone(), join(&dest, &[base_of(src)])))
            .collect());
    }
    Ok(srcs
        .first()
        .map(|src| (src.clone(), dest))
        .into_iter()
        .collect())
}

/// `points_at_itself`: the link at `dest` would resolve to `dest` itself.
pub(super) fn points_at_itself(
    src: &str,
    dest: &str,
    symbolic: bool,
    cwd: &str,
    host: &Host,
) -> Result<bool, Raised> {
    if src.contains('$') || dest.contains('$') {
        return Ok(false);
    }
    let where_ = join(&realpath(&dirname(dest), host), &[basename(dest)]);
    let target = if symbolic {
        if isabs(src) {
            src.to_owned()
        } else {
            join(&dirname(dest), &[src])
        }
    } else {
        match resolve(src, cwd, host)?.filter(|t| !t.is_empty()) {
            Some(t) => t,
            None => return Ok(false),
        }
    };
    let target = normpath(&expanduser(&target, host)?);
    Ok(realpath(&target, host) == where_ || normpath(&target) == where_)
}
