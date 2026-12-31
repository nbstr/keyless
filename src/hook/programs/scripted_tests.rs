//! Perl, Ruby, JavaScript and PHP programs: a read passes, a write, an open
//! that is not a read, or a run-time decision is a write.

use super::writes;
use crate::hook::shell::program_source::Language as L;

#[test]
fn readers_pass() {
    for (language, program) in [
        (L::Perl, "print if /keyless/"),
        (L::Perl, "open(my $f, '<', $ARGV[0]); print <$f>"),
        (L::Perl, "open(F, 'x.json'); print <F>"),
        (L::Ruby, "puts File.read(ARGV[0])"),
        (L::Ruby, "File.open(ARGV[0], 'r') { |f| puts f.read }"),
        (L::Ruby, "$stdout.write(File.read(ARGV[0]))"),
        (L::Js, "console.log(require('fs').readFileSync(p, 'utf8'))"),
        (
            L::Js,
            "const o = JSON.parse(s); console.log(o['enabled'], a[0])",
        ),
        (L::Js, "fs.openSync(p)"),
        (L::Php, "echo file_get_contents($p);"),
        (L::Php, "$f = fopen($p, 'r');"),
    ] {
        assert!(!writes(language, program), "{language:?}: {program}");
    }
}

#[test]
fn writers_are_writes() {
    for (language, program) in [
        (L::Perl, "unlink $ARGV[0]"),
        (L::Perl, "$^I = ''; print"),
        (L::Perl, "path($p)->spew('x')"),
        (L::Perl, "open(my $f, '>', $ARGV[0])"),
        (L::Perl, "open(F, \">$p\")"),
        (L::Perl, "open(F, $mode, $p)"),
        (L::Ruby, "File.write(ARGV[0], '{}')"),
        (L::Ruby, "FileUtils.rm(p)"),
        (L::Ruby, "f.write('x')"),
        (L::Ruby, "File.open(p, 'w')"),
        (L::Ruby, "open('|cat')"),
        (L::Js, "fs.writeFileSync(p, '{}')"),
        (L::Js, "Deno.writeTextFile(p, '')"),
        (L::Js, "Bun.write(p, '')"),
        (L::Js, "fs.openSync(p, 'w')"),
        (L::Js, "fs.openSync(p, mode)"),
        (L::Php, "file_put_contents($argv[1], '{}');"),
        (L::Php, "fopen($p, 'a');"),
        (L::Php, "new SplFileObject($p)"),
    ] {
        assert!(writes(language, program), "{language:?}: {program}");
    }
}

#[test]
fn a_run_time_decision_is_a_write() {
    for (language, program) in [
        (L::Perl, "system('x')"),
        (L::Perl, "`ls`"),
        (L::Perl, "require $m"),
        (L::Perl, "&$f()"),
        (L::Ruby, "send(:x)"),
        (L::Ruby, "%x(ls)"),
        (L::Ruby, "require m"),
        (L::Js, "require('child_process')"),
        (L::Js, "obj[key]()"),
        (L::Js, "import('x')"),
        (L::Js, "require(m)"),
        (L::Php, "eval($x);"),
        (L::Php, "$f($x);"),
    ] {
        assert!(writes(language, program), "{language:?}: {program}");
    }
}

#[test]
fn a_lookbehind_word_inside_another_word_is_not_the_call() {
    assert!(!writes(L::Perl, "print $copy"));
    assert!(!writes(L::Perl, "print $x->copyright"));
    assert!(!writes(L::Perl, "my $system = 1; print $system"));
    assert!(!writes(L::Perl, "print 'reopen'"));
    assert!(!writes(L::Ruby, "STDOUT.write('x')"));
}

#[test]
fn a_language_not_read_here_writes() {
    assert!(writes(L::Opaque, "display dialog \"x\""));
}
