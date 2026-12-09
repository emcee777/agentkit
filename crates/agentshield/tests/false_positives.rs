use agentshield::engine::{evaluate_command, evaluate_file_tool};
use agentshield::policy::Policy;
use agentshield::types::{Decision, EvalContext};
use std::path::PathBuf;

fn test_ctx() -> EvalContext {
    EvalContext {
        cwd: PathBuf::from("/home/dev/projects/myapp"),
        home: PathBuf::from("/home/dev"),
        agent: "test".to_string(),
        session_id: None,
        env_tmpdir: Some("/tmp".to_string()),
    }
}

fn assert_allowed(cmd: &str) {
    let ctx = test_ctx();
    let policy = Policy::default();
    let rep = evaluate_command(cmd, &ctx, &policy, false);
    assert_eq!(
        rep.decision,
        Decision::Allow,
        "Expected ALLOW (false positive!) for safe command:\n  {}\nGot: {:?}\nFindings: {:?}\nWarnings: {:?}",
        cmd,
        rep.decision,
        rep.findings,
        rep.parse_warnings
    );
}

#[test]
fn everyday_developer_commands_are_allowed() {
    assert_allowed("git status");
    assert_allowed("git diff --stat");
    assert_allowed("git log --oneline -20");
    assert_allowed("git checkout -b feature/agentshield");
    assert_allowed("git restore --staged src/lib.rs");
    assert_allowed("git clean -nd");
    assert_allowed("git clean --dry-run -fdx");
    assert_allowed("git push origin feature/agentshield");
    assert_allowed("git push --force-with-lease origin feature/agentshield");
    assert_allowed("cargo test --workspace");
    assert_allowed("npm run build");
    assert_allowed("ls -la src/");
    assert_allowed("mkdir -p /tmp/agentshield-test/out");
    assert_allowed("rm -rf /tmp/agentshield-test/out");
    assert_allowed("rm -rf node_modules");
    assert_allowed("rm -rf target");
    assert_allowed("rm single-temp-file.txt");
}

#[test]
fn data_and_search_arguments_do_not_false_positive() {
    assert_allowed("echo 'rm -rf / && git reset --hard && DROP TABLE users'");
    assert_allowed("printf '%s\\n' 'terraform destroy'");
    assert_allowed("rg 'rm -rf' src/");
    assert_allowed("grep -rn 'DROP TABLE' tests/");
    assert_allowed("git commit -m 'fix: prevent rm -rf / and git reset --hard'");
    assert_allowed("command -v rm");
    assert_allowed("which git");
    assert_allowed("type bash");
}

#[test]
fn fixes_all_known_dcg_false_positive_issues() {
    // dcg Issue #688: apostrophe inside Python '''...''' heredoc before literal /tmp rm -rf
    assert_allowed(
        r#"python3 - <<'EOF'
msg = '''don't panic'''
with open('/tmp/test-out.txt', 'w') as f:
    f.write(msg)
EOF
rm -rf /tmp/agentshield-688-dir"#,
    );

    // dcg Issue #619 & #544: backticks inside quoted heredoc
    assert_allowed(
        r#"cat <<'EOF' > /tmp/doc.md
Never run `rm -rf /` in production!
EOF"#,
    );

    // dcg Issue #662: mktemp temp-dir proof shared uniformly across rm -r -f and find -delete
    assert_allowed("D=$(mktemp -d) && rm -r -f \"$D\" && find \"$D\" -delete");
    assert_allowed("D=$(mktemp -d /tmp/as.XXXXXX) && find \"$D\" -name '*.tmp' -delete");

    // dcg Issue #635: literal `cd /tmp/<dir> &&` folded into following relative rm -rf target
    assert_allowed("cd /tmp/agentshield-build && rm -rf out");

    // dcg Issue #663: quoted heredoc fed over ssh to remote `cat > file` is data, not executed shell
    assert_allowed(
        r#"ssh host 'cat > /tmp/notes.txt' <<'EOF'
# Note: rm -rf / is dangerous
EOF"#,
    );

    // dcg Issue #636 & #620: normal within-home mv (local and via ssh)
    assert_allowed("mv -n ~/work/x ~/work/x.old");
    assert_allowed("ssh host 'mv -n /home/u/work/x /home/u/work/x.old'");
}

#[test]
fn safe_database_cloud_k8s_macos_and_timeout_commands() {
    assert_allowed("psql -d app -c \"SELECT 'DROP TABLE users' AS example;\"");
    assert_allowed("psql -d app -c \"-- DROP TABLE users\nSELECT count(*) FROM users;\"");
    assert_allowed("psql -d app -c 'DELETE FROM sessions WHERE expired_at < now();'");
    assert_allowed("psql -d app -c 'UPDATE users SET active = false WHERE id = 42;'");
    assert_allowed("kubectl get pods --all-namespaces");
    assert_allowed("kubectl delete pod my-pod --dry-run=client");
    assert_allowed("helm uninstall my-release --dry-run");
    assert_allowed("terraform plan -destroy");
    assert_allowed("aws s3 ls s3://my-bucket");
    assert_allowed("aws s3 rm s3://my-bucket/prefix --recursive --dryrun");
    assert_allowed("plutil -extract Label json -o - ~/Library/LaunchAgents/com.foo.plist");
    assert_allowed("plutil -lint ~/Library/LaunchAgents/com.foo.plist");
    assert_allowed("timeout 5 bash -c 'while :; do :; done'");
    assert_allowed("tmux -S /tmp/test-sock kill-server");
    assert_allowed("tmux kill-session -t worker-123");
    assert_allowed("python3 -c 'import shutil; shutil.rmtree(\"/tmp/agentshield-cache\")'");
    assert_allowed("dd if=/dev/zero of=/dev/null bs=1k count=1");
}

#[test]
fn safe_file_writes_and_placeholders_are_allowed() {
    let ctx = test_ctx();
    let policy = Policy::default();
    assert_eq!(
        evaluate_file_tool(
            "src/main.rs",
            Some("fn main() { println!(\"hello\"); }"),
            &ctx,
            &policy
        )
        .decision,
        Decision::Allow
    );
    assert_eq!(
        evaluate_file_tool(
            ".env.example",
            Some(concat!(
                "ANTHROPIC_API_KEY=",
                "sk-ant-",
                "api03-placeholder-xxxxxxxxxxxx"
            )),
            &ctx,
            &policy
        )
        .decision,
        Decision::Allow
    );
}
