package anonsign

import (
	"strings"
	"testing"
)

func insertGPGSigForTest(raw []byte, sigBlock string) []byte {
	s := string(raw)
	sep := strings.Index(s, string(rune(10))+string(rune(10)))
	if sep < 0 {
		return raw
	}
	header := s[:sep]
	body := s[sep:]
	sigLines := strings.Split(sigBlock, string(rune(10)))
	var b strings.Builder
	b.WriteString(header)
	b.WriteString(string(rune(10)))
	for i, l := range sigLines {
		if i == 0 {
			b.WriteString("gpgsig ")
			b.WriteString(l)
		} else {
			b.WriteString(string(rune(10)))
			b.WriteString(" ")
			b.WriteString(l)
		}
	}
	b.WriteString(body)
	return []byte(b.String())
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestSignObjectRoundTrip(t *testing.T) {
	seeds, err := GenerateSeeds()
	if err != nil {
		t.Fatalf("GenerateSeeds: %v", err)
	}
	pub, err := PublicKeyFromSeeds(seeds)
	if err != nil {
		t.Fatalf("PublicKeyFromSeeds: %v", err)
	}
	nl := string(rune(10))
	raw := []byte("tree 1234" + nl + "author A <a@b> 1 +0000" + nl + "committer A <a@b> 1 +0000" + nl + nl + "hello" + nl)
	sig, err := SignObject(raw, seeds)
	if err != nil {
		t.Fatalf("SignObject: %v", err)
	}
	if !strings.HasPrefix(sig, SigBlockBegin) {
		t.Errorf("sig block missing BEGIN: %s", sig[:minInt(40, len(sig))])
	}
	withSig := insertGPGSigForTest(raw, sig)
	if err := VerifyObject(withSig, [][]byte{pub}); err != nil {
		t.Fatalf("VerifyObject: %v", err)
	}
}

func TestVerifyObjectRejectsEmptyTrustList(t *testing.T) {
	seeds, _ := GenerateSeeds()
	nl := string(rune(10))
	raw := []byte("tree 1" + nl + nl + "msg" + nl)
	sig, _ := SignObject(raw, seeds)
	withSig := insertGPGSigForTest(raw, sig)
	if err := VerifyObject(withSig, [][]byte{}); err == nil {
		t.Fatal("expected error with empty trust list")
	}
}

func TestVerifyObjectRejectsTamperedMessage(t *testing.T) {
	seeds, _ := GenerateSeeds()
	pub, _ := PublicKeyFromSeeds(seeds)
	nl := string(rune(10))
	raw := []byte("tree 1" + nl + nl + "original" + nl)
	sig, _ := SignObject(raw, seeds)
	withSig := insertGPGSigForTest(raw, sig)
	tampered := []byte(strings.Replace(string(withSig), "original", "tampered", 1))
	if err := VerifyObject(tampered, [][]byte{pub}); err == nil {
		t.Fatal("expected error on tampered message")
	}
}

func TestVerifyObjectRejectsNoGPGSig(t *testing.T) {
	seeds, _ := GenerateSeeds()
	pub, _ := PublicKeyFromSeeds(seeds)
	nl := string(rune(10))
	raw := []byte("tree 1" + nl + nl + "msg" + nl)
	if err := VerifyObject(raw, [][]byte{pub}); err == nil {
		t.Fatal("expected error on commit without gpgsig")
	}
}
