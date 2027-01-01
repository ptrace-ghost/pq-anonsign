package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"pq-anonsign/pkg/anonsign"
	"pq-anonsign/pkg/aiverify"
	"pq-anonsign/pkg/githook"
	"pq-anonsign/pkg/scanner"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]

	// Handle global -h/--help
	if cmd == "-h" || cmd == "--help" {
		printUsage()
		os.Exit(0)
	}

	args := os.Args[2:]

	switch cmd {
	case "init":
		initCmd(args)
	case "keygen":
		keygenCmd(args)
	case "sign":
		signCmd(args)
	case "verify":
		verifyCmd(args)
	case "verify-commit":
		verifyCommitCmd(args)
	case "sign-object":
		signObjectCmd(args)
	case "verify-object":
		verifyObjectCmd(args)
	case "install-gpg":
		installGPGCmd(args)
	case "revoke":
		revokeCmd(args)
	case "check":
		checkCmd(args)
	case "install-hook":
		installHookCmd(args)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`PQ-AnonSign - Hybrid Post-Quantum Git Commit Signing (not an anonymity tool)

Setup:
  pq-anonsign init                      Create your identity and trust your own key
  pq-anonsign install-gpg               Sign every "git commit" automatically (v2.0)
  pq-anonsign install-hook              Install client hooks (v1.1 mode)
  pq-anonsign install-hook --bare --repo <path>
                                        Install the server pre-receive hook

Keys:
  pq-anonsign revoke <pubkey-hex>       Revoke a key (on this machine only)

Verify:
  pq-anonsign verify-commit <oid>       Verify a commit in a repository
  pq-anonsign verify-object             Verify a v2.0 commit object from stdin
  pq-anonsign verify <sig> <pubkey>     Verify a v1.1 payload signature

Other:
  pq-anonsign sign                      Sign a v1.1 payload
  pq-anonsign sign-object               Sign a commit object from stdin (used by git)
  pq-anonsign check --diff <diff>       Static + AI security check
  pq-anonsign keygen                    Legacy demo keypair

Run "pq-anonsign <command> -h" for options.`)
}

func initCmd(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign init\n\nGenerates persistent seeds, saves them to ~/.pq-anonsign/identity.key,\nand adds the derived public key to ~/.pq-anonsign/trusted.\n\nRun once per user/machine.\n")
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	seeds, err := anonsign.GenerateSeeds()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating seeds: %v\n", err)
		os.Exit(1)
	}

	if err := anonsign.SaveIdentity(seeds); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving identity: %v\n", err)
		os.Exit(1)
	}

	pub, err := anonsign.PublicKeyFromSeeds(seeds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error deriving public key: %v\n", err)
		os.Exit(1)
	}

	if err := anonsign.AddTrusted(pub); err != nil {
		fmt.Fprintf(os.Stderr, "Error adding to trust list: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Identity initialized.")
	fmt.Println("Public key (share with peers to add to their trusted lists):")
	fmt.Println(hex.EncodeToString(pub))
}

func keygenCmd(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	ttl := fs.Duration("ttl", 5*60*1000000000, "Key TTL in nanoseconds (default 5min)")
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign keygen [-ttl <nanoseconds>]\n\nGenerates an ephemeral Ed25519+ML-DSA-44 keypair with 5-minute TTL.\nThe private key is kept in memory only (never written to disk).\nOutputs the public key (hex) to stdout.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	kp, err := anonsign.GenerateEphemeralKeyPair(*ttl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating keypair: %v\n", err)
		os.Exit(1)
	}

	pubKey := kp.MarshalPublicKey()
	fmt.Println(hex.EncodeToString(pubKey))

	// Store private key in memory only (not written to disk)
	// In production, this would be kept in memory or secure enclave
	_ = kp
}

func signCmd(args []string) {
    fs := flag.NewFlagSet("sign", flag.ExitOnError)
    pubKeyHex := fs.String("pubkey", "", "Public key (hex) - for verification output")
    treeHash := fs.String("tree", "", "Tree hash (hex) - defaults to git write-tree")
    parentHash := fs.String("parent", "", "Parent commit hash (hex) - defaults to HEAD")
    parentsList := fs.String("parents", "", "Comma-separated parent hashes (overrides -parent)")
    message := fs.String("message", "", "Commit message body (without pq-anonsign-* trailers)")
    messageFile := fs.String("message-file", "", "Path to file with commit message (overrides -message)")
    help := fs.Bool("h", false, "Show help")
    fs.BoolVar(help, "help", false, "Show help")
    fs.Usage = func() {
        fmt.Fprintf(fs.Output(), "Usage: pq-anonsign sign [options]\n\nSigns a v1.1 payload (tree + parents + message) using persistent identity.\nOutputs the signature (hex) to stdout.\n\nOptions:\n")
        fs.PrintDefaults()
    }
    fs.Parse(args)

    if *help {
        fs.Usage()
        os.Exit(0)
    }

    var th string
    if *treeHash != "" {
        th = *treeHash
    } else {
        cmd := exec.Command("git", "write-tree")
        out, err := cmd.Output()
        if err != nil {
            fmt.Fprintf(os.Stderr, "Error getting tree hash: %v\n", err)
            os.Exit(1)
        }
        th = strings.TrimSpace(string(out))
    }

    var parents []string
    if *parentsList != "" {
        for _, p := range strings.Split(*parentsList, ",") {
            p = strings.TrimSpace(p)
            if p != "" {
                parents = append(parents, p)
            }
        }
    } else if *parentHash != "" {
        parents = []string{*parentHash}
    } else {
        cmd := exec.Command("git", "rev-parse", "-q", "--verify", "HEAD")
        out, err := cmd.Output()
        if err != nil {
            parents = []string{"0000000000000000000000000000000000000000"}
        } else {
            parents = []string{strings.TrimSpace(string(out))}
        }
    }

    var msgBody []byte
    if *messageFile != "" {
        data, err := os.ReadFile(*messageFile)
        if err != nil {
            fmt.Fprintf(os.Stderr, "Error reading message file: %v\n", err)
            os.Exit(1)
        }
        msgBody = []byte(anonsign.StripTrailers(string(data)))
    } else if *message != "" {
        msgBody = []byte(*message)
    }

    payload := anonsign.Payload{
        Tree:    th,
        Parents: parents,
        Message: msgBody,
    }

    seeds, err := anonsign.LoadIdentity()
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error loading identity: %v\n", err)
        os.Exit(1)
    }
    defer func() {
        for i := range seeds.Ed {
            seeds.Ed[i] = 0
        }
        for i := range seeds.ML {
            seeds.ML[i] = 0
        }
    }()

    sig, err := anonsign.SignPayloadWithSeeds(payload, seeds)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error signing: %v\n", err)
        os.Exit(1)
    }

    fmt.Println(hex.EncodeToString(sig))

    if *pubKeyHex == "" {
        pubKey, err := anonsign.PublicKeyFromSeeds(seeds)
        if err != nil {
            fmt.Fprintf(os.Stderr, "Error deriving public key: %v\n", err)
            os.Exit(1)
        }
        fmt.Println("pq-anonsign-pub:", hex.EncodeToString(pubKey))
    }
}

func verifyCmd(args []string) {
    fs := flag.NewFlagSet("verify", flag.ExitOnError)
    treeHash := fs.String("tree", "", "Tree hash (hex) - defaults to git write-tree")
    parentHash := fs.String("parent", "", "Parent commit hash (hex) - defaults to HEAD")
    parentsList := fs.String("parents", "", "Comma-separated parent hashes (overrides -parent)")
    message := fs.String("message", "", "Commit message body (without pq-anonsign-* trailers)")
    messageFile := fs.String("message-file", "", "Path to file with commit message (overrides -message)")
    help := fs.Bool("h", false, "Show help")
    fs.BoolVar(help, "help", false, "Show help")
    fs.Usage = func() {
        fmt.Fprintf(fs.Output(), "Usage: pq-anonsign verify [options] <signature-hex> <pubkey-hex>\n\nVerifies a v1.1 signature against tree + parents + message.\n\nOptions:\n")
        fs.PrintDefaults()
    }
    fs.Parse(args)

    if *help {
        fs.Usage()
        os.Exit(0)
    }

    if fs.NArg() < 2 {
        fs.Usage()
        os.Exit(1)
    }

    var th string
    if *treeHash != "" {
        th = *treeHash
    } else {
        cmd := exec.Command("git", "write-tree")
        out, err := cmd.Output()
        if err != nil {
            fmt.Fprintf(os.Stderr, "Error getting tree hash: %v\n", err)
            os.Exit(1)
        }
        th = strings.TrimSpace(string(out))
    }

    var parents []string
    if *parentsList != "" {
        for _, p := range strings.Split(*parentsList, ",") {
            p = strings.TrimSpace(p)
            if p != "" {
                parents = append(parents, p)
            }
        }
    } else if *parentHash != "" {
        parents = []string{*parentHash}
    } else {
        cmd := exec.Command("git", "rev-parse", "-q", "--verify", "HEAD")
        out, err := cmd.Output()
        if err != nil {
            parents = []string{"0000000000000000000000000000000000000000"}
        } else {
            parents = []string{strings.TrimSpace(string(out))}
        }
    }

    var msgBody []byte
    if *messageFile != "" {
        data, err := os.ReadFile(*messageFile)
        if err != nil {
            fmt.Fprintf(os.Stderr, "Error reading message file: %v\n", err)
            os.Exit(1)
        }
        content := string(data)
        sigCount := 0
        pubCount := 0
        for _, l := range strings.Split(content, "\n") {
            if strings.HasPrefix(l, "pq-anonsign-sig:") {
                sigCount++
            }
            if strings.HasPrefix(l, "pq-anonsign-pub:") {
                pubCount++
            }
        }
        if sigCount > 1 || pubCount > 1 {
            fmt.Fprintf(os.Stderr, "ERROR: duplicate pq-anonsign trailers (sig=%d pub=%d)\n", sigCount, pubCount)
            os.Exit(1)
        }
        msgBody = []byte(anonsign.StripTrailers(content))
    } else if *message != "" {
        msgBody = []byte(*message)
    }

    sigHex := fs.Arg(0)
    pubKeyHex := fs.Arg(1)

    sigBytes, err := hex.DecodeString(sigHex)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Invalid signature hex: %v\n", err)
        os.Exit(1)
    }

    pubKeyBytes, err := hex.DecodeString(pubKeyHex)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Invalid public key hex: %v\n", err)
        os.Exit(1)
    }

    trusted, err := anonsign.LoadTrusted()
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error loading trust list: %v\n", err)
        os.Exit(1)
    }

    payload := anonsign.Payload{
        Tree:    th,
        Parents: parents,
        Message: msgBody,
    }

    if !anonsign.VerifyPayloadTrusted(payload, sigBytes, pubKeyBytes, trusted) {
        fmt.Fprintf(os.Stderr, "ERROR: Invalid signature\n")
        os.Exit(1)
    }

    fmt.Println("OK: Valid post-quantum signature")
}

func verifyCommitCmd(args []string) {
	fs := flag.NewFlagSet("verify-commit", flag.ExitOnError)
	repo := fs.String("repo", ".", "Repository path")
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign verify-commit [options] <commit-oid>\n\nVerifies a commit object's v1.1 signature against the trust list.\nReads the commit object via git cat-file. Fail-closed on any error.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	if fs.NArg() < 1 {
		fs.Usage()
		os.Exit(1)
	}

	oid := fs.Arg(0)

	trusted, err := anonsign.LoadTrusted()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading trust list: %v\n", err)
		os.Exit(1)
	}

	if err := githook.VerifyCommitObject(*repo, oid, trusted); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("OK: commit %s verified\n", oid)
}

func signObjectCmd(args []string) {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
		os.Exit(1)
	}
	if len(data) == 0 {
		fmt.Fprintln(os.Stderr, "ERROR: empty input on stdin")
		os.Exit(1)
	}

	seeds, err := anonsign.LoadIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading identity: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		for i := range seeds.Ed {
			seeds.Ed[i] = 0
		}
		for i := range seeds.ML {
			seeds.ML[i] = 0
		}
	}()

	sigBlock, err := anonsign.SignObject(data, seeds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error signing object: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(sigBlock)
	fmt.Fprintln(os.Stderr, "[GNUPG:] SIG_CREATED D")
}

func verifyObjectCmd(args []string) {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
		os.Exit(1)
	}
	if len(data) == 0 {
		fmt.Fprintln(os.Stderr, "ERROR: empty input on stdin")
		os.Exit(1)
	}

	trusted, err := anonsign.LoadTrusted()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading trust list: %v\n", err)
		os.Exit(1)
	}

	if err := anonsign.VerifyObject(data, trusted); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("OK: valid v2.0 commit object signature")
}

func installGPGCmd(args []string) {
	fs := flag.NewFlagSet("install-gpg", flag.ExitOnError)
	repo := fs.String("repo", ".", "Repository root path")
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Parse(args)
	if *help {
		fs.Usage()
		os.Exit(0)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "home dir: %v\n", err)
		os.Exit(1)
	}
	wrapperDir := filepath.Join(home, ".pq-anonsign")
	if err := os.MkdirAll(wrapperDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}
	wrapperPath := filepath.Join(wrapperDir, "gpg-wrapper.sh")

	wrapper := `#!/bin/sh
case "$*" in
  *--verify*)
    echo "pq-anonsign: git verify-commit via gpg.program is not supported" >&2
    echo "Use pq-anonsign verify-object directly on the commit." >&2
    exit 1
    ;;
  *)
    exec pq-anonsign sign-object
    ;;
esac
`

	if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "write wrapper: %v\n", err)
		os.Exit(1)
	}

	if err := exec.Command("git", "-C", *repo, "config", "gpg.program", wrapperPath).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "git config gpg.program: %v\n", err)
		os.Exit(1)
	}
	if err := exec.Command("git", "-C", *repo, "config", "commit.gpgsign", "true").Run(); err != nil {
		fmt.Fprintf(os.Stderr, "git config commit.gpgsign: %v\n", err)
		os.Exit(1)
	}

	if err := githook.InstallPreMergeOnly(*repo); err != nil {
		fmt.Fprintf(os.Stderr, "install pre-merge-commit: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("v2.0 setup complete:")
	fmt.Printf("  - wrapper: %s\n", wrapperPath)
	fmt.Println("  - git config gpg.program: set")
	fmt.Println("  - git config commit.gpgsign: true")
	fmt.Println("  - pre-merge-commit hook: installed")
	fmt.Println("Note: do not run install-hook (v1.1 mode) in the same repo.")
}

func revokeCmd(args []string) {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign revoke <pubkey-hex>\n\nAdds the public key to ~/.pq-anonsign/revoked and removes it from trusted.\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	if fs.NArg() < 1 {
		fs.Usage()
		os.Exit(1)
	}

	pubHex := strings.TrimSpace(fs.Arg(0))
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid public key hex: %v\n", err)
		os.Exit(1)
	}

	if err := anonsign.AddRevoked(pubBytes); err != nil {
		fmt.Fprintf(os.Stderr, "Error adding to revoked list: %v\n", err)
		os.Exit(1)
	}

	if err := anonsign.RemoveTrusted(pubBytes); err != nil {
		fmt.Fprintf(os.Stderr, "Error removing from trusted list: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("OK: public key revoked and removed from trusted list")
}

func checkCmd(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	diff := fs.String("diff", "", "Git diff to analyze")
	aiURL := fs.String("ai-url", "http://localhost:3001", "AI verification endpoint")
	skipAI := fs.Bool("skip-ai", false, "Skip AI verification (static scan only)")
	useGitleaks := fs.Bool("use-gitleaks", false, "Also run gitleaks for advanced secret detection (fail-closed if gitleaks not in PATH)")
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign check --diff <diff> [--ai-url <url>]\n\nRuns static security scan + AI verification on a git diff.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	if *diff == "" {
		fs.Usage()
		os.Exit(1)
	}

	// Run static scanner
	findings, err := scanner.ScanDiff(*diff)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scanner error: %v\n", err)
		os.Exit(1)
	}

	if *useGitleaks {
		glFindings, err := scanner.RunGitleaks(*diff)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: gitleaks failed (fail-closed):", err)
			os.Exit(1)
		}
		findings = append(findings, glFindings...)
	}

	hasHigh := false
	for _, f := range findings {
		fmt.Printf("[%s] Line %d: %s - %s\n", strings.ToUpper(f.Severity), f.Line, f.Rule, f.Message)
		if f.Severity == "high" {
			hasHigh = true
		}
	}

	if hasHigh {
		fmt.Fprintf(os.Stderr, "\nERROR: High severity findings detected\n")
		os.Exit(1)
	}

	if *skipAI {
		fmt.Fprintln(os.Stderr, "WARNING: AI verification skipped (--skip-ai). Static scan only.")
		fmt.Println("\nAll checks passed (static only).")
		return
	}

	// Run AI verification - FAIL-CLOSED on any error
	passed, reason, err := aiverify.VerifyDiffWithAI(*diff, *aiURL, 25*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: AI verification failed (fail-closed): %v\n", err)
		os.Exit(1)
	}
	if !passed {
		fmt.Fprintf(os.Stderr, "\nERROR: AI verification failed: %s\n", reason)
		os.Exit(1)
	}
	fmt.Println("AI verification:", reason)

	fmt.Println("\nAll checks passed.")
}

func installHookCmd(args []string) {
	fs := flag.NewFlagSet("install-hook", flag.ExitOnError)
	repo := fs.String("repo", ".", "Repository root path")
	bare := fs.Bool("bare", false, "Install server-side pre-receive hook (for bare repos)")
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign install-hook [-repo <path>]\n\nInstalls git hooks (commit-msg, pre-merge-commit) for PQ-AnonSign.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	if *bare {
		if err := githook.InstallPreReceive(*repo); err != nil {
			fmt.Fprintf(os.Stderr, "Error installing pre-receive hook: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Server-side pre-receive hook installed successfully.")
		return
	}

	err := githook.Install(*repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error installing hooks: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Git hooks installed successfully:")
	fmt.Println("  - .git/hooks/commit-msg")
	fmt.Println("  - .git/hooks/pre-merge-commit")
}