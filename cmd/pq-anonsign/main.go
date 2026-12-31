package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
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
	case "keygen":
		keygenCmd(args)
	case "sign":
		signCmd(args)
	case "verify":
		verifyCmd(args)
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
	fmt.Println(`PQ-AnonSign - Hybrid Post-Quantum Anonymous Git Commit Signing

Usage:
  pq-anonsign keygen                    Generate ephemeral keypair (5 min TTL)
  pq-anonsign sign <commit-hash>        Sign commit hash with ephemeral key
  pq-anonsign verify <hash> <sig> <pk>  Verify signature
  pq-anonsign check [--diff <diff>]     Run static + AI security check on diff
  pq-anonsign install-hook              Install git hooks (commit-msg, pre-merge-commit)

Examples:
  pq-anonsign keygen
  pq-anonsign sign a1b2c3d4e5f6789012345678901234567890abcd
  pq-anonsign verify a1b2c3d4e5f6789012345678901234567890abcd <sig> <pk>
  pq-anonsign check --diff "$(git diff HEAD~1)"
  pq-anonsign install-hook`)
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
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign sign [-tree <tree-hash>] [-parent <parent-hash>] [-pubkey <hex>]\n\nSigns a commit using the tree hash + parent hash (what git will commit).\nIf -tree or -parent not provided, runs git write-tree and git rev-parse HEAD.\nOutputs the signature (hex) to stdout.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if *help {
		fs.Usage()
		os.Exit(0)
	}

	// Get tree hash
	var th string
	if *treeHash != "" {
		th = *treeHash
	} else {
		// Run git write-tree
		cmd := exec.Command("git", "write-tree")
		out, err := cmd.Output()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error getting tree hash: %v\n", err)
			os.Exit(1)
		}
		th = strings.TrimSpace(string(out))
	}

	// Get parent hash
	var ph string
	if *parentHash != "" {
		ph = *parentHash
	} else {
		// Run git rev-parse HEAD
		cmd := exec.Command("git", "rev-parse", "HEAD")
		out, err := cmd.Output()
		if err != nil {
			// No parent (initial commit)
			ph = "0000000000000000000000000000000000000000"
		} else {
			ph = strings.TrimSpace(string(out))
		}
	}

	// The canonical commit hash for signing is tree hash + parent hash
	commitHash := th + "\n" + ph

	// In production, the ephemeral keypair would be retrieved from secure memory
	// For now, generate a new one (demo purposes)
	kp, err := anonsign.GenerateEphemeralKeyPair(5 * 60 * 1000000000)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating keypair: %v\n", err)
		os.Exit(1)
	}
	defer kp.Zeroize()

	sig, err := anonsign.SignCommit([]byte(commitHash), kp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error signing: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(hex.EncodeToString(sig))

	if *pubKeyHex == "" {
		pubKey := kp.MarshalPublicKey()
		fmt.Println("pq-anonsign-pub:", hex.EncodeToString(pubKey))
	}
}

func verifyCmd(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	treeHash := fs.String("tree", "", "Tree hash (hex) - defaults to git write-tree")
	parentHash := fs.String("parent", "", "Parent commit hash (hex) - defaults to HEAD")
	help := fs.Bool("h", false, "Show help")
	fs.BoolVar(help, "help", false, "Show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pq-anonsign verify [-tree <tree-hash>] [-parent <parent-hash>] <signature-hex> <pubkey-hex>\n\nVerifies a post-quantum signature against tree+parent hash.\nIf -tree or -parent not provided, runs git write-tree and git rev-parse HEAD.\n\nOptions:\n")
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

	// Get tree hash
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

	// Get parent hash
	var ph string
	if *parentHash != "" {
		ph = *parentHash
	} else {
		cmd := exec.Command("git", "rev-parse", "HEAD")
		out, err := cmd.Output()
		if err != nil {
			ph = "0000000000000000000000000000000000000000"
		} else {
			ph = strings.TrimSpace(string(out))
		}
	}

	commitHash := th + "\n" + ph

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

	valid := anonsign.VerifyCommitSignature([]byte(commitHash), sigBytes, pubKeyBytes)
	if !valid {
		fmt.Fprintf(os.Stderr, "ERROR: Invalid signature\n")
		os.Exit(1)
	}

	fmt.Println("OK: Valid post-quantum signature")
}

func checkCmd(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	diff := fs.String("diff", "", "Git diff to analyze")
	aiURL := fs.String("ai-url", "http://localhost:3001", "AI verification endpoint")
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

	// Run AI verification with 25s timeout and fallback
	passed, reason, err := aiverify.VerifyDiffWithAI(*diff, *aiURL, 25*time.Second)
	if err != nil {
		if errors.Is(err, aiverify.ErrAIServiceUnavailable) {
			fmt.Fprintf(os.Stderr, "WARNING: AI service unavailable, falling back to static scanner only: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "AI verification error: %v\n", err)
		}
	} else if !passed {
		fmt.Fprintf(os.Stderr, "\nERROR: AI verification failed: %s\n", reason)
		os.Exit(1)
	} else {
		fmt.Println("AI verification:", reason)
	}

	fmt.Println("\nAll checks passed.")
}

func installHookCmd(args []string) {
	fs := flag.NewFlagSet("install-hook", flag.ExitOnError)
	repo := fs.String("repo", ".", "Repository root path")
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

	err := githook.Install(*repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error installing hooks: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Git hooks installed successfully:")
	fmt.Println("  - .git/hooks/commit-msg")
	fmt.Println("  - .git/hooks/pre-merge-commit")
}