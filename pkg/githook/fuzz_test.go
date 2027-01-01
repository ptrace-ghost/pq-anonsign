package githook

import "testing"

func FuzzSplitMessageTrailers(f *testing.F) {
	f.Add("feat: msg")
	f.Add("feat\n\npq-anonsign-sig: abc\npq-anonsign-pub: def")
	f.Add("feat\n\npq-anonsign-sig: a\npq-anonsign-sig: b\npq-anonsign-pub: c")
	f.Fuzz(func(t *testing.T, msg string) {
		_, _, _, _ = SplitMessageTrailers(msg)
	})
}
