package dnsupd

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

// TestServer is an in-memory authoritative server for one zone, for tests:
// it applies TSIG-signed TXT updates and answers TXT queries, over TCP.
type TestServer struct {
	Addr string
	Zone string
	Key  *Key
	// Lookup, when set, adds TXT values from elsewhere (a hook's output file).
	Lookup func(name string) []string

	mu      sync.Mutex
	txt     map[string][]string // fqdn -> values
	Updates int
	ln      net.Listener
}

// NewTestServer listens on 127.0.0.1 and serves until Close.
func NewTestServer(zone string, k *Key) (*TestServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &TestServer{Addr: ln.Addr().String(), Zone: Fqdn(zone), Key: k, txt: map[string][]string{}, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s, nil
}

func (s *TestServer) Close() { s.ln.Close() }

// TXT returns the values stored for name.
func (s *TestServer) TXT(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.txt[Fqdn(name)]...)
}

func (s *TestServer) serve(c net.Conn) {
	defer c.Close()
	for {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		resp := s.handle(msg)
		if resp == nil {
			return
		}
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
	}
}

func (s *TestServer) reply(req *Message, flags uint16, rcode int, answers []RR, mac []byte, raw []byte) []byte {
	b := header(req.ID, 0x8000|flags|uint16(rcode), len(req.Question), len(answers), 0, 0)
	for _, q := range req.Question {
		b, _ = AppendName(b, q.Name)
		b = binary.BigEndian.AppendUint16(b, q.Type)
		b = binary.BigEndian.AppendUint16(b, q.Class)
	}
	for _, a := range answers {
		b, _ = appendRR(b, a)
	}
	if mac != nil {
		b, _, _ = Sign(b, s.Key, mac, time.Now())
	}
	return b
}

func (s *TestServer) handle(raw []byte) []byte {
	m, err := Parse(raw)
	if err != nil {
		return nil
	}
	switch m.Opcode {
	case OpQuery:
		if len(m.Question) != 1 {
			return s.reply(m, 0, 1, nil, nil, raw)
		}
		q := m.Question[0]
		s.mu.Lock()
		var ans []RR
		vals := append([]string{}, s.txt[q.Name]...)
		if s.Lookup != nil {
			vals = append(vals, s.Lookup(q.Name)...)
		}
		for _, v := range vals {
			ans = append(ans, RR{Name: q.Name, Type: TypeTXT, Class: ClassIN, TTL: 60, Data: TXTData(v)})
		}
		s.mu.Unlock()
		return s.reply(m, 0x0400, 0, ans, nil, raw) // authoritative
	case OpUpdate:
		flags := uint16(OpUpdate << 11)
		if s.Key == nil || m.TSIG == nil {
			return s.reply(m, flags, 5, nil, nil, raw) // REFUSED
		}
		_, mac, err := Verify(raw, s.Key, nil, time.Now())
		if err != nil {
			return s.reply(m, flags, 9, nil, nil, raw) // NOTAUTH, unsigned
		}
		if len(m.Question) != 1 || m.Question[0].Name != s.Zone {
			return s.reply(m, flags, 10, nil, mac, raw) // NOTZONE
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, r := range m.Answers {
			if r.Type != TypeTXT {
				continue
			}
			v := TXTStrings(r.Data)
			switch r.Class {
			case ClassIN:
				s.txt[r.Name] = append(s.txt[r.Name], v)
			case ClassNON:
				var keep []string
				for _, x := range s.txt[r.Name] {
					if x != v {
						keep = append(keep, x)
					}
				}
				if keep == nil {
					delete(s.txt, r.Name)
				} else {
					s.txt[r.Name] = keep
				}
			}
		}
		s.Updates++
		return s.reply(m, flags, 0, nil, mac, raw)
	}
	return s.reply(m, 0, 4, nil, nil, raw)
}
