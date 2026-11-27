package main

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func ask(t *testing.T, p *Proxy, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	packed, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.answerDNS(packed)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil {
		t.Fatal(err)
	}
	if m.ID != 42 || !m.Response {
		t.Fatalf("bad header: %+v", m.Header)
	}
	return m
}

func TestAnswerDNS(t *testing.T) {
	p := &Proxy{match: newMatcher([]Service{{Name: "d", Enabled: true, Domains: []string{"discord.com"}}})}

	m := ask(t, p, "updates.discord.com.", dnsmessage.TypeA)
	if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Fatalf("A: %+v", m)
	}
	if a := m.Answers[0].Body.(*dnsmessage.AResource).A; a != localAnswer {
		t.Fatalf("A answer %v", a)
	}
	if m := ask(t, p, "discord.com.", dnsmessage.TypeAAAA); m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		t.Fatalf("AAAA should be empty: %+v", m)
	}
	if m := ask(t, p, "example.com.", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
		t.Fatalf("unlisted name should be refused: %+v", m)
	}
}
