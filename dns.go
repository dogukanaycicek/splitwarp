package main

import (
	"errors"
	"log"
	"net"

	"golang.org/x/net/dns/dnsmessage"
)

// Listed names resolve to this computer for apps that use the system resolver; the
// transparent listener on port 443 then picks their connections up.
var localAnswer = [4]byte{127, 0, 0, 1}

const localAnswerTTL = 60

// serveDNS answers the questions the system sends for the listed domains (see resolver_*.go).
// It only listens on loopback and only answers for names of enabled services.
func (p *Proxy) serveDNS(logger *log.Logger) {
	pc, err := net.ListenPacket("udp", dnsListenAddr)
	if err != nil {
		logger.Printf("dns: %v: apps that ignore the proxy setting are not covered", err)
		return
	}
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if resp, err := p.answerDNS(buf[:n]); err == nil {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

// answerDNS gives 127.0.0.1 for A questions about listed names. Every other type (AAAA,
// HTTPS, ...) gets an empty answer so clients use that A record; other names are refused.
func (p *Proxy) answerDNS(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	h, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := parser.Question()
	if err != nil {
		return nil, err
	}
	rh := dnsmessage.Header{
		ID:                 h.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   h.RecursionDesired,
		RecursionAvailable: true,
	}
	matched := p.match.match(q.Name.String()) != nil
	if !matched {
		rh.RCode = dnsmessage.RCodeRefused
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), rh)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if matched && q.Type == dnsmessage.TypeA && q.Class == dnsmessage.ClassINET {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		rr := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: localAnswerTTL}
		if err := b.AResource(rr, dnsmessage.AResource{A: localAnswer}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}
