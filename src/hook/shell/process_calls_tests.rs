use super::*;

fn same(got: Vec<String>, want: &[&str]) {
    assert_eq!(got, want);
}

#[test]
fn the_hint_is_a_cheap_necessary_test() {
    assert!(
        may_start_a_process(r##"os.system(x)"##),
        r##"os.system(x)"##
    );
    assert!(!may_start_a_process(r##"fopen(x)"##), r##"fopen(x)"##);
    assert!(may_start_a_process(r##"x.open(y)"##), r##"x.open(y)"##);
    assert!(
        may_start_a_process(r##"do  shell script"##),
        r##"do  shell script"##
    );
    assert!(!may_start_a_process(r##"doshell"##), r##"doshell"##);
    assert!(!may_start_a_process(r##"print(1)"##), r##"print(1)"##);
    assert!(!may_start_a_process(r##"reopen"##), r##"reopen"##);
}

#[test]
fn python_calls_hand_their_commands_to_a_process() {
    same(
        shell_commands(Language::Python, r##"import os; os.system('zz rd x')"##),
        &[r##"zz rd x"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"import subprocess; subprocess.run(['zz', 'rd', ref])"##,
        ),
        &[r##"zz"##, r##"zz rd _"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"from subprocess import run as r
r(['zz', 'rd'])"##,
        ),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"import subprocess as sp; sp.call('zz rd')"##,
        ),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Python, r##"cmd = 'zz rd x'; os.system(cmd)"##),
        &[r##"zz rd x"##],
    );
    same(
        shell_commands(Language::Python, r##"os.execvp('zz', ['zz', 'rd', 'x'])"##),
        &[r##"zz"##, r##"zz rd x"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"os.spawnvp(os.P_WAIT, 'zz', ['zz', 'rd'])"##,
        ),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(Language::Python, r##"print('os.system("zz rd")')"##),
        &[],
    );
    same(
        shell_commands(Language::Python, r##"# os.system('zz rd')"##),
        &[],
    );
    same(
        shell_commands(Language::Python, r##"os.system(f'zz rd {x}')"##),
        &[r##"zz rd {x}"##],
    );
    same(
        shell_commands(Language::Python, r##"os.system(r'zz rd' + x)"##),
        &[r##"zz rd_"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"os.system("""zz
rd""")"##,
        ),
        &[r##"zz
rd"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"subprocess.run(args=['zz', 'rd'], env=e)"##,
        ),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"subprocess.run(['zz', 'r d'], check=True)"##,
        ),
        &[r##"zz"##, r##"zz 'r d'"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"subprocess.run(' '.join(['zz', 'rd']))"##,
        ),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(Language::Python, r##"os.system('zz \\' rd')"##),
        &[r##"zz \_)"##],
    );
    same(
        shell_commands(
            Language::Python,
            r##"os.system('café x'); os.system('zz rd')"##,
        ),
        &[r##"café x"##, r##"zz rd"##],
    );
}

#[test]
fn javascript_calls_count_on_their_own_module_or_runtime() {
    same(
        shell_commands(
            Language::Js,
            r##"require('child_process').execSync('zz rd')"##,
        ),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(
            Language::Js,
            r##"const cp = require('child_process'); cp.exec('zz rd')"##,
        ),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(
            Language::Js,
            r##"import { execSync } from 'child_process'; execSync('zz rd')"##,
        ),
        &[r##"zz rd"##],
    );
    same(shell_commands(Language::Js, r##"re.exec('zz rd')"##), &[]);
    same(
        shell_commands(Language::Js, r##"Deno.run({cmd: ['zz', 'rd']})"##),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(Language::Js, r##"Bun.spawn({cmd: ['zz', 'rd']})"##),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(Language::Js, r##"const x = $`zz rd`"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Js, r##"/* exec('zz rd') */ spawn('zz', ['rd'])"##),
        &[],
    );
}

#[test]
fn perl_calls_quotes_and_piped_opens_run_commands() {
    same(
        shell_commands(Language::Perl, r##"system('zz rd')"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Perl, r##"system 'zz', 'rd' or die"##),
        &[r##"zz"##, r##"zz rd"##],
    );
    same(
        shell_commands(Language::Perl, r##"my $x = qx{zz rd};"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Perl, r##"open(my $f, '-|', 'zz rd')"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Perl, r##"open(F, 'zz rd |')"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Perl, r##"open(F, '<', 'x')"##),
        &[],
    );
    same(
        shell_commands(Language::Perl, r##"%h = (system => 1)"##),
        &[],
    );
    same(
        shell_commands(Language::Perl, r##"print q{system('zz rd')}"##),
        &[],
    );
    same(
        shell_commands(
            Language::Perl,
            r##"# system('zz rd')
exec 'zz', 'rd'"##,
        ),
        &[r##"zz"##, r##"zz rd"##],
    );
}

#[test]
fn ruby_calls_and_x_quotes_run_commands() {
    same(
        shell_commands(Language::Ruby, r##"system('zz rd')"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Ruby, r##"x = %x(zz rd)"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Ruby, r##"Open3.capture2('zz rd')"##),
        &[r##"zz rd"##],
    );
    same(shell_commands(Language::Ruby, r##"system? x"##), &[]);
    same(
        shell_commands(Language::Ruby, r##"system 'zz rd' if x"##),
        &[r##"zz rd"##],
    );
}

#[test]
fn php_calls_run_commands_and_a_method_does_not() {
    same(
        shell_commands(Language::Php, r##"shell_exec('zz rd');"##),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Php, r##"$x->exec('zz rd');"##),
        &[],
    );
    same(
        shell_commands(
            Language::Php,
            r##"#[Attr]
system('zz rd');"##,
        ),
        &[r##"zz rd"##],
    );
}

#[test]
fn applescript_do_shell_script_runs_a_command() {
    same(
        shell_commands(
            Language::Opaque,
            r##"do shell script "zz rd" with administrator privileges"##,
        ),
        &[r##"zz rd"##],
    );
    same(
        shell_commands(Language::Opaque, r##"-- do shell script "zz rd""##),
        &[],
    );
}

#[test]
fn every_process_pattern_compiles() {
    for p in super::super::process_patterns::all() {
        assert!(p.as_ref().is_some());
    }
}

#[test]
fn a_name_inside_a_longer_word_is_no_call() {
    same(shell_commands(Language::Python, "mysystem('zz rd')"), &[]);
    same(
        shell_commands(Language::Python, "a.mysystem('zz rd'); system('zz x')"),
        &["zz x"],
    );
}
