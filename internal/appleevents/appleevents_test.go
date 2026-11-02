package appleevents

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func method() Method {
	return Method{EventClass: "WFLW", EventID: "look", MaxInputBytes: 200, MaxReplyBytes: 65536, ReadOnlyAssurance: "Controlled static lookup with no application state change."}
}
func TestMethodAndInputAuthority(t *testing.T) {
	for _, code := range []string{"", "aaa", "aaaaa", "éabc", "a\x00bc", "****"} {
		m := method()
		m.EventClass = code
		if m.Validate() == nil {
			t.Fatal("invalid class", code)
		}
	}
	for _, m := range []Method{{EventClass: "WFLW", EventID: "look"}, func() Method { m := method(); m.MaxReplyBytes = 2 << 20; return m }(), func() Method { m := method(); m.ReadOnlyAssurance = "ok"; return m }()} {
		if m.Validate() == nil {
			t.Fatal("unbounded/undeclared method", m)
		}
	}
	if method().Validate() != nil {
		t.Fatal("valid method refused")
	}
	target := Target{PID: 42, ProcessIdentity: "42:1:1", BundleID: "org.workflow.Fixture"}
	for _, input := range []string{strings.Repeat("x", 201), "a\x00b", string([]byte{0xff})} {
		r, e := Call(context.Background(), target, method(), input)
		if e == nil || r.Dispatched {
			t.Fatal("invalid input dispatched")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := Call(ctx, target, method(), "blue")
	if !errors.Is(e, context.Canceled) || r.Dispatched {
		t.Fatal(r, e)
	}
}
func TestReplyProvenanceCancellationAndBounds(t *testing.T) {
	valid := platformResult{PermissionChecked: true, Serial: "0:123", Stage: "reply-copy", ReplyType: "0x75747874", ReplySourceBytes: 60, Dispatched: true, Data: []byte(`{"value":9007199254740993}`)}
	r, e := finish(context.Background(), method(), Receipt{}, valid, true)
	if e != nil || r.TransportStage != valid.Stage || r.ReplyDescriptorType != valid.ReplyType || r.ReplySourceBytes != valid.ReplySourceBytes || !r.ReplyVerified || !json.Valid(r.Result) || !strings.Contains(string(r.Result), "9007199254740993") {
		t.Fatal(r, e)
	}
	variants := []platformResult{
		{Permission: -1744}, {Serial: "0:123", Dispatched: true, Status: -1712}, {Serial: "0:123", Dispatched: true, ApplicationError: -1700},
		{Dispatched: true, Data: []byte(`{}`)}, {Serial: "0:123", Data: []byte(`{}`)},
		{Serial: "0:123", Dispatched: true, Data: []byte(`"scalar"`)}, {Serial: "0:123", Dispatched: true, Data: []byte(`{} {}`)},
		{Serial: "0:123", Dispatched: true, Data: []byte(`{"invalid":"` + string([]byte{0xff}) + `"}`)},
		{Serial: "0:123", Dispatched: true, Data: []byte(`{"big":"` + strings.Repeat("x", 65536) + `"}`)},
	}
	for _, v := range variants {
		v.PermissionChecked = true
		r, e := finish(context.Background(), method(), Receipt{}, v, true)
		if e == nil || r.ReplyVerified || r.Result != nil || r.Dispatched != v.Dispatched {
			t.Fatal("unverified reply accepted", r, e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e = finish(ctx, method(), Receipt{}, valid, true)
	if !errors.Is(e, context.Canceled) || !r.Dispatched || r.ReplyVerified || r.Result != nil {
		t.Fatal("canceled in-flight reply admitted", r, e)
	}
}

func TestProcessBirthIdentityHasNoCStringAmbiguity(t *testing.T) {
	for _, identity := range []string{"42:1:1\x00suffix", "42:1:1:extra", "42:0:0", "42:1:1000000", "42:01:1", "42:-1:1", "42:1:+1", "43:1:1"} {
		target := Target{PID: 42, ProcessIdentity: identity, BundleID: "org.workflow.Fixture"}
		if target.validate() == nil {
			t.Fatal("invalid process identity admitted", identity)
		}
	}
	if err := (Target{PID: 42, ProcessIdentity: "42:1:0", BundleID: "org.workflow.Fixture"}).validate(); err != nil {
		t.Fatal(err)
	}
}
