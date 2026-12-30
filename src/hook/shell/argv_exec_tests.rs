use super::*;

fn starts(head: &str, words: &[&str]) -> Vec<usize> {
    command_starts(head, words)
}

#[test]
fn a_script_that_execs_its_argv_runs_the_words_after_it() {
    assert_eq!(
        starts("perl", &["-e", "'alarm 90; exec @ARGV'", "zz", "rd"]),
        vec![2]
    );
    assert_eq!(starts("ruby", &["-e", "'exec(*ARGV)'", "zz"]), vec![2]);
    assert_eq!(starts("perl", &["-e'exec @ARGV'", "zz"]), vec![1]);
}

#[test]
fn argv_zero_names_the_script_where_the_language_says_so() {
    assert_eq!(
        starts(
            "python3",
            &[
                "-c",
                "'import os,sys; os.execvp(sys.argv[1], sys.argv[1:])'",
                "zz",
                "rd"
            ]
        ),
        vec![2]
    );
    assert_eq!(
        starts(
            "node",
            &[
                "-e",
                "'require(\"child_process\").spawnSync(process.argv[1], process.argv.slice(2))'",
                "zz"
            ]
        ),
        vec![2]
    );
    assert_eq!(
        starts(
            "php",
            &[
                "-r",
                "'passthru(implode(\" \", array_slice($argv, 1)));'",
                "zz"
            ]
        ),
        vec![2]
    );
}

#[test]
fn every_start_up_to_the_skipped_arguments_is_a_candidate() {
    assert_eq!(
        starts(
            "perl",
            &["-e", "'alarm shift; exec @ARGV'", "90", "zz", "rd"]
        ),
        vec![2, 3]
    );
    assert_eq!(
        starts("perl", &["-e", "'my ($t, @c) = @ARGV; exec @c'", "9", "zz"]),
        vec![2, 3]
    );
}

#[test]
fn a_script_that_runs_something_else_hands_over_data() {
    assert!(
        starts(
            "python3",
            &[
                "-c",
                "'import subprocess,sys; subprocess.run([\"wc\", sys.argv[1]])'",
                "f"
            ]
        )
        .is_empty()
    );
    assert!(starts("perl", &["-e", "'print 1'", "zz"]).is_empty());
    assert!(
        starts("perl", &["-e", "'$x->exec(@ARGV)'", "zz"]).is_empty(),
        "a method of that name is no process call"
    );
    assert!(starts("cat", &["x"]).is_empty());
}

#[test]
fn a_name_is_renamed_only_where_it_stands_alone() {
    assert_eq!(rename_word("c x.c cc c", "c"), "ARGV x.c cc ARGV");
}

#[test]
fn a_name_bound_to_the_argv_runs_it_too() {
    assert_eq!(
        starts(
            "python3",
            &[
                "-c",
                "'import os,sys; a=sys.argv[1:]; os.execvp(a[0], a)'",
                "zz",
                "rd"
            ]
        ),
        vec![2]
    );
}
