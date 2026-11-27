use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("mask-tool-test-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("unable to create test directory: {error}"),
            }
        }
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mask_tool"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn mapping_exists_only_on_request_and_matches_the_output() {
    let dir = TestDir::new();
    let input = b"a@example.test\na@example.test\nTOKEN=abc\tdef\nb@example.test\n";
    let expected =
        b"[MASKED_EMAIL_1]\n[MASKED_EMAIL_1]\nTOKEN=[MASKED_SECRET_1]\n[MASKED_EMAIL_2]\n";

    let result = dir.run(&[], input);
    assert!(result.status.success());
    assert_eq!(result.stdout, expected);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    assert!(!String::from_utf8_lossy(&result.stderr).contains("対応表には"));

    let result = dir.run(&["--map-out", "local.tsv"], input);
    assert!(result.status.success());
    assert_eq!(result.stdout, expected);
    assert_eq!(
        fs::read(dir.0.join("local.tsv")).unwrap(),
        b"[MASKED_EMAIL_1]\ta@example.test\n[MASKED_SECRET_1]\tabc\tdef\n[MASKED_EMAIL_2]\tb@example.test\n"
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(stderr.matches("警告: 対応表には").count(), 1);
    assert!(!stderr.contains("a@example.test"));

    let result = dir.run(&["--map-out", "local.tsv", "-o", "local.tsv"], b"KEY=new\n");
    assert_eq!(result.status.code(), Some(1));
    assert!(
        fs::read(dir.0.join("local.tsv"))
            .unwrap()
            .starts_with(b"[MASKED_EMAIL_1]\t")
    );
}

#[test]
fn flags_work_with_multiple_input_files_and_output_path() {
    let dir = TestDir::new();
    fs::write(dir.0.join("dict.txt"), "株式会社ABC\n").unwrap();
    fs::write(dir.0.join("first.log"), "株式会社ABC a@example.test\n").unwrap();
    fs::write(dir.0.join("second.log"), "a@example.test 株式会社ABC\n").unwrap();
    let result = dir.run(
        &[
            "first.log",
            "-o",
            "masked.log",
            "--dict",
            "dict.txt",
            "second.log",
        ],
        b"",
    );
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(
        fs::read_to_string(dir.0.join("masked.log")).unwrap(),
        "[MASKED_TERM_1] [MASKED_EMAIL_1]\n[MASKED_EMAIL_1] [MASKED_TERM_1]\n"
    );
}

#[test]
fn invalid_utf8_fails_and_leaves_no_mapping() {
    let dir = TestDir::new();
    let result = dir.run(&["--map-out", "local.tsv"], b"a@example.test\n\xff\nlast\n");
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stdout, b"[MASKED_EMAIL_1]\n");
    assert!(String::from_utf8_lossy(&result.stderr).contains("2行目に非UTF-8検出"));
    assert!(!dir.0.join("local.tsv").exists());
}
