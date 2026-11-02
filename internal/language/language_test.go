package language

import "testing"

func TestBoundedLanguagePreferences(t *testing.T) {
	for _, tags := range [][]string{{}, {"*"}, {"fr;q=0.8"}, {"en_US"}, {"en\r\nCookie:x"}, {"fr", "FR"}, {"en", "fr", "ja", "de", "it", "es", "pt"}, {"x-private"}, {"en-a"}, {"en-u-ca-gregory"}, {"sl-rozaj-rozaj"}} {
		if Validate(tags) == nil {
			t.Fatal("invalid preferences accepted", tags)
		}
	}
	for _, tags := range [][]string{nil, {"fr-FR", "fr", "en"}, {"zh-Hant-TW"}, {"sr-Latn-RS"}} {
		if e := Validate(tags); e != nil {
			t.Fatal(tags, e)
		}
	}
	if Header([]string{"fr-FR", "fr", "en"}) != "fr-FR,fr;q=0.9,en;q=0.8" {
		t.Fatal("wrong preference weights")
	}
}
