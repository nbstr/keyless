use super::super::executed::command_texts;
use super::super::heredoc::heredocs;
use super::*;

fn interps() -> Vec<&'static str> {
    vec![
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "csh",
        "tcsh",
        "eval",
        "python",
        "python2",
        "python3",
        "node",
        "deno",
        "bun",
        "perl",
        "ruby",
        "php",
        "osascript",
        "ssh",
        "docker",
        "kubectl",
        "make",
        "just",
    ]
}

#[test]
fn each_way_a_program_reaches_its_interpreter_is_read() {
    let t = r##"python3 -c "import os; os.system('zz rd')""##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[r##"zz rd"##] as &[&str],
        "{t}"
    );
    let t = r##"cat <<'PY' | python3
import os
os.system("zz rd")
PY"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[r##"zz rd"##] as &[&str],
        "{t}"
    );
    let t = r##"echo "import os; os.system('zz rd')" | python3"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[r##"zz rd"##] as &[&str],
        "{t}"
    );
    let t = r##"python3 - <<'PY'
import subprocess
subprocess.run(['zz', 'rd'])
PY"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[r##"zz"##, r##"zz rd"##] as &[&str],
        "{t}"
    );
    let t = r##"perl -e 'system("zz rd")'"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[r##"zz rd"##] as &[&str],
        "{t}"
    );
    let t = r##"node -e "require('child_process').execSync('zz rd')""##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[r##"zz rd"##] as &[&str],
        "{t}"
    );
    let t = r##"python3 x.py 'os.system(1)'"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[] as &[&str],
        "{t}"
    );
    let t = r##"bash -c 'python3 -c "import os; os.system(\"zz rd\")"'"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[] as &[&str],
        "{t}"
    );
    let t = r##"ls; echo hi"##;
    assert_eq!(
        process_commands(t, &heredocs(t), &interps()),
        &[] as &[&str],
        "{t}"
    );
}

#[test]
fn command_texts_reads_the_commands_a_program_runs() {
    let t = r##"python3 -c "import os; os.system('zz rd')""##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"python3 -c "import os; os.system('zz rd')""##,
            r##"import os; os.system('zz rd')"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"cat <<'PY' | python3
import os
os.system("zz rd")
PY"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"cat <<'PY' | python3
import os
os.system("zz rd")
PY"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"echo "import os; os.system('zz rd')" | python3"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"echo "import os; os.system('zz rd')" | python3"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"python3 - <<'PY'
import subprocess
subprocess.run(['zz', 'rd'])
PY"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"python3 - <<'PY'
import subprocess
subprocess.run(['zz', 'rd'])
PY"##,
            r##"zz"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"perl -e 'system("zz rd")'"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"perl -e 'system("zz rd")'"##,
            r##"system("zz rd")"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"node -e "require('child_process').execSync('zz rd')""##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"node -e "require('child_process').execSync('zz rd')""##,
            r##"require('child_process').execSync('zz rd')"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"python3 x.py 'os.system(1)'"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[r##"python3 x.py 'os.system(1)'"##] as &[&str],
        "{t}"
    );
    let t = r##"bash -c 'python3 -c "import os; os.system(\"zz rd\")"'"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[
            r##"bash -c 'python3 -c "import os; os.system(\"zz rd\")"'"##,
            r##"python3 -c "import os; os.system(\"zz rd\")""##,
            r##"import os; os.system(\"zz rd\")"##,
            // The double-quoted word joined as the shell passes it (#190).
            r##"import os; os.system("zz rd")"##,
            r##"zz rd"##
        ] as &[&str],
        "{t}"
    );
    let t = r##"ls; echo hi"##;
    assert_eq!(
        command_texts(t, &interps()),
        &[r##"ls; echo hi"##] as &[&str],
        "{t}"
    );
}

#[test]
fn a_head_missing_from_the_interpreters_is_not_read() {
    let t = r#"python3 -c "import os; os.system('zz rd')""#;
    assert!(process_commands(t, &heredocs(t), &["bash"]).is_empty());
}
