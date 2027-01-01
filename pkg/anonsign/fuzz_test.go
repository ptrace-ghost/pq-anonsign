package anonsign

import "testing"

func FuzzExtractGPGSig(f *testing.F) {
	f.Add([]byte("tree abc\n\nmsg"))
	f.Add([]byte("tree abc\ngpgsig -----BEGIN X-----\n abc\n -----END X-----\n\nmsg"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = extractGPGSig(data)
	})
}
