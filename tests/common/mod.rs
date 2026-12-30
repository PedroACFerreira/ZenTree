#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
use zentree::confinement::TestScratchDir;

pub struct TestEnv {
    pub scratch: TestScratchDir,
    pub cache_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub repo_dir: PathBuf,
}

impl TestEnv {
    pub fn new(tag: &str) -> Self {
        let scratch = TestScratchDir::create(tag).expect("create TestScratchDir");
        let root = scratch.path();
        let cache_dir = root.join("ztree-cache");
        let tmp_dir = root.join("scratch-tmp");
        let repo_dir = root.join("donor-repo");
        fs::create_dir_all(&cache_dir).expect("cache_dir");
        fs::create_dir_all(&tmp_dir).expect("tmp_dir");
        fs::create_dir_all(&repo_dir).expect("repo_dir");

        let env = Self { scratch, cache_dir, tmp_dir, repo_dir };
        env.git(&env.repo_dir, &["init", "-q", "-b", "main"]);
        env.git(&env.repo_dir, &["config", "user.email", "test@zentree.local"]);
        env.git(&env.repo_dir, &["config", "user.name", "ZenTree Test"]);
        fs::write(
            env.repo_dir.join(".gitignore"),
            b".venv/\nnode_modules/\ntarget/\n.pytest_cache/\n",
        )
        .expect("write .gitignore");
        fs::create_dir_all(env.repo_dir.join("src")).expect("mkdir src");
        fs::write(
            env.repo_dir.join("src/lib.rs"),
            b"pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n",
        )
        .expect("write lib.rs");
        fs::write(env.repo_dir.join("README.md"), b"# Donor Repo\n").expect("write README");
        env.git(&env.repo_dir, &["add", "."]);
        env.git(&env.repo_dir, &["commit", "-q", "-m", "initial seed"]);
        env
    }

    pub fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        let out = Command::new("git")
            .current_dir(cwd)
            .env("LC_ALL", "C")
            .env("TMPDIR", &self.tmp_dir)
            .env("GIT_AUTHOR_NAME", "ZenTree Test")
            .env("GIT_AUTHOR_EMAIL", "test@zentree.local")
            .env("GIT_COMMITTER_NAME", "ZenTree Test")
            .env("GIT_COMMITTER_EMAIL", "test@zentree.local")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "2")
            .env("GIT_CONFIG_KEY_0", "core.autocrlf")
            .env("GIT_CONFIG_VALUE_0", "false")
            .env("GIT_CONFIG_KEY_1", "core.longpaths")
            .env("GIT_CONFIG_VALUE_1", "true")
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed in {}: {}",
            args,
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    pub fn ztree_cmd(&self) -> Command {
        let bin = env!("CARGO_BIN_EXE_ztree");
        let mut cmd = Command::new(bin);
        cmd.current_dir(&self.repo_dir)
            .env("ZTREE_CACHE_DIR", &self.cache_dir)
            .env("TMPDIR", &self.tmp_dir)
            .env("ZTREE_NO_STATS", "1")
            .env("ZTREE_NO_AUTO_UPDATE", "1")
            .env("GIT_AUTHOR_NAME", "ZenTree Test")
            .env("GIT_AUTHOR_EMAIL", "test@zentree.local")
            .env("GIT_COMMITTER_NAME", "ZenTree Test")
            .env("GIT_COMMITTER_EMAIL", "test@zentree.local")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "2")
            .env("GIT_CONFIG_KEY_0", "core.autocrlf")
            .env("GIT_CONFIG_VALUE_0", "false")
            .env("GIT_CONFIG_KEY_1", "core.longpaths")
            .env("GIT_CONFIG_VALUE_1", "true")
            .env("LC_ALL", "C");
        cmd
    }

    pub fn run_ok(&self, args: &[&str]) -> String {
        let out = self.ztree_cmd().args(args).output().expect("run ztree");
        assert!(
            out.status.success(),
            "ztree {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn run_err(&self, args: &[&str]) -> Output {
        let out = self.ztree_cmd().args(args).output().expect("run ztree");
        assert!(
            !out.status.success(),
            "expected ztree {:?} to fail, but it succeeded:\nstdout: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        );
        out
    }
}
