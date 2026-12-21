// Package dnsupd sends RFC 2136 dynamic DNS updates signed with TSIG
// (RFC 8945), and reads TXT records from a given server. It covers what an
// ACME dns-01 solver needs: add and delete one TXT record, over TCP, with
// HMAC-SHA256 or HMAC-SHA512. Written against the standard library so CECI
// needs no DNS module.
package dnsupd

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
	"time"
)

const (
	TypeTXT  = 16
	TypeSOA  = 6
	TypeTSIG = 250
	ClassIN  = 1
	ClassNON = 254
	ClassANY = 255

	OpQuery  = 0
	OpUpdate = 5

	fudge = 300
)

// Key is a TSIG key. Algorithm is hmac-sha256 (default) or hmac-sha512.
type Key struct {
	Name      string
	Algorithm string
	Secret    []byte
}

func (k *Key) alg() (string, func() hash.Hash, error) {
	switch strings.ToLower(strings.TrimSuffix(k.Algorithm, ".")) {
	case "", "hmac-sha256":
		return "hmac-sha256.", sha256.New, nil
	case "hmac-sha512":
		return "hmac-sha512.", sha512.New, nil
	}
	return "", nil, fmt.Errorf("TSIG algorithm %q is not supported (use hmac-sha256 or hmac-sha512)", k.Algorithm)
}

// Fqdn lower-cases a name and ends it with a dot.
func Fqdn(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// AppendName writes a domain name in wire format (no compression).
func AppendName(b []byte, name string) ([]byte, error) {
	name = Fqdn(name)
	if name == "." {
		return append(b, 0), nil
	}
	if len(name) > 255 {
		return nil, errors.New("dns: name too long")
	}
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("dns: bad label in %q", name)
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0), nil
}

// TXTData is the RDATA of a TXT record holding value.
func TXTData(value string) []byte {
	var out []byte
	for len(value) > 255 {
		out = append(out, 255)
		out = append(out, value[:255]...)
		value = value[255:]
	}
	out = append(out, byte(len(value)))
	return append(out, value...)
}

// RR is a resource record to write.
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

func appendRR(b []byte, r RR) ([]byte, error) {
	b, err := AppendName(b, r.Name)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, r.Type)
	b = binary.BigEndian.AppendUint16(b, r.Class)
	b = binary.BigEndian.AppendUint32(b, r.TTL)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.Data)))
	return append(b, r.Data...), nil
}

// header writes a message header.
func header(id uint16, flags uint16, qd, an, ns, ar int) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], uint16(qd))
	binary.BigEndian.PutUint16(b[6:], uint16(an))
	binary.BigEndian.PutUint16(b[8:], uint16(ns))
	binary.BigEndian.PutUint16(b[10:], uint16(ar))
	return b
}

func newID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// UpdateMessage builds an UPDATE for zone with the given update RRs.
func UpdateMessage(id uint16, zone string, updates []RR) ([]byte, error) {
	b := header(id, OpUpdate<<11, 1, 0, len(updates), 0)
	b, err := AppendName(b, zone)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, TypeSOA)
	b = binary.BigEndian.AppendUint16(b, ClassIN)
	for _, r := range updates {
		if b, err = appendRR(b, r); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// ---- TSIG ----

func tsigVars(b []byte, k *Key, alg string, signed uint64, errCode uint16, other []byte) ([]byte, error) {
	b, err := AppendName(b, k.Name)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, ClassANY)
	b = binary.BigEndian.AppendUint32(b, 0)
	if b, err = AppendName(b, alg); err != nil {
		return nil, err
	}
	b = append(b, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	b = binary.BigEndian.AppendUint16(b, fudge)
	b = binary.BigEndian.AppendUint16(b, errCode)
	b = binary.BigEndian.AppendUint16(b, uint16(len(other)))
	return append(b, other...), nil
}

// Sign appends a TSIG record to msg. prior is the request MAC when signing
// a response (nil for a request). It returns the signed message and its MAC.
func Sign(msg []byte, k *Key, prior []byte, now time.Time) ([]byte, []byte, error) {
	return sign(msg, k, prior, uint64(now.Unix()), 0)
}

func sign(msg []byte, k *Key, prior []byte, signed uint64, errCode uint16) ([]byte, []byte, error) {
	alg, h, err := k.alg()
	if err != nil {
		return nil, nil, err
	}
	if len(msg) < 12 {
		return nil, nil, errors.New("dns: short message")
	}
	mac := hmac.New(h, k.Secret)
	if prior != nil {
		mac.Write(binary.BigEndian.AppendUint16(nil, uint16(len(prior))))
		mac.Write(prior)
	}
	mac.Write(msg)
	vars, err := tsigVars(nil, k, alg, signed, errCode, nil)
	if err != nil {
		return nil, nil, err
	}
	mac.Write(vars)
	sum := mac.Sum(nil)

	var rdata []byte
	if rdata, err = AppendName(rdata, alg); err != nil {
		return nil, nil, err
	}
	rdata = append(rdata, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	rdata = binary.BigEndian.AppendUint16(rdata, fudge)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(sum)))
	rdata = append(rdata, sum...)
	rdata = append(rdata, msg[0:2]...) // original ID
	rdata = binary.BigEndian.AppendUint16(rdata, errCode)
	rdata = binary.BigEndian.AppendUint16(rdata, 0)

	out := append([]byte{}, msg...)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	if out, err = appendRR(out, RR{Name: k.Name, Type: TypeTSIG, Class: ClassANY, Data: rdata}); err != nil {
		return nil, nil, err
	}
	return out, sum, nil
}

// TSIG errors (RFC 8945 section 5.3).
var tsigErrors = map[uint16]string{16: "BADSIG", 17: "BADKEY", 18: "BADTIME", 22: "BADTRUNC"}

// Verify checks the TSIG record that ends msg (signed with k; prior is the
// request MAC when msg is a response). It returns the message without the
// TSIG record, and the MAC.
func Verify(msg []byte, k *Key, prior []byte, now time.Time) ([]byte, []byte, error) {
	m, err := Parse(msg)
	if err != nil {
		return nil, nil, err
	}
	if m.TSIG == nil {
		return nil, nil, errors.New("dns: the message is not signed")
	}
	t := m.TSIG
	if Fqdn(t.KeyName) != Fqdn(k.Name) {
		return nil, nil, fmt.Errorf("dns: signed with key %s, expected %s", t.KeyName, k.Name)
	}
	if name, ok := tsigErrors[t.Error]; ok {
		return nil, nil, fmt.Errorf("dns: the server rejected the TSIG signature (%s)", name)
	}
	alg, h, err := k.alg()
	if err != nil {
		return nil, nil, err
	}
	if Fqdn(t.Algorithm) != alg {
		return nil, nil, fmt.Errorf("dns: TSIG algorithm %s, expected %s", t.Algorithm, alg)
	}
	stripped := append([]byte{}, msg[:t.Offset]...)
	binary.BigEndian.PutUint16(stripped[10:], binary.BigEndian.Uint16(stripped[10:])-1)
	binary.BigEndian.PutUint16(stripped[0:], t.OrigID)
	mac := hmac.New(h, k.Secret)
	if prior != nil {
		mac.Write(binary.BigEndian.AppendUint16(nil, uint16(len(prior))))
		mac.Write(prior)
	}
	mac.Write(stripped)
	vars, err := tsigVars(nil, k, alg, t.Signed, t.Error, t.Other)
	if err != nil {
		return nil, nil, err
	}
	mac.Write(vars)
	if !hmac.Equal(mac.Sum(nil), t.MAC) {
		return nil, nil, errors.New("dns: bad TSIG signature")
	}
	if d := int64(t.Signed) - now.Unix(); d > int64(t.Fudge) || -d > int64(t.Fudge) {
		return nil, nil, errors.New("dns: TSIG time is outside the allowed window (check the clocks)")
	}
	return stripped, t.MAC, nil
}

// ---- parsing ----

// TSIGRecord is a parsed TSIG record.
type TSIGRecord struct {
	KeyName, Algorithm string
	Signed             uint64
	Fudge              uint16
	MAC                []byte
	OrigID, Error      uint16
	Other              []byte
	Offset             int // where the record starts in the message
}

// Message is the part of a parsed message CECI looks at.
type Message struct {
	ID       uint16
	Opcode   int
	Response bool
	Rcode    int
	Question []Question // zone section of an UPDATE
	Answers  []ParsedRR // update section of an UPDATE
	TSIG     *TSIGRecord
}

type Question struct {
	Name        string
	Type, Class uint16
}

type ParsedRR struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	Data        []byte
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for jumps := 0; ; {
		if off >= len(msg) {
			return "", 0, errors.New("dns: truncated name")
		}
		c := int(msg[off])
		switch {
		case c == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".") + "."), end, nil
		case c&0xC0 == 0xC0:
			if off+1 >= len(msg) || jumps > 20 {
				return "", 0, errors.New("dns: bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			jumps++
		default:
			if off+1+c > len(msg) {
				return "", 0, errors.New("dns: truncated label")
			}
			labels = append(labels, string(msg[off+1:off+1+c]))
			off += 1 + c
		}
	}
}

// Parse reads a message's header, question, answer and the trailing TSIG.
func Parse(msg []byte) (*Message, error) {
	if len(msg) < 12 {
		return nil, errors.New("dns: short message")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	m := &Message{ID: binary.BigEndian.Uint16(msg), Opcode: int(flags>>11) & 0xF, Response: flags&0x8000 != 0, Rcode: int(flags & 0xF)}
	counts := []int{int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:])),
		int(binary.BigEndian.Uint16(msg[8:])), int(binary.BigEndian.Uint16(msg[10:]))}
	off := 12
	for i := 0; i < counts[0]; i++ {
		name, n, err := readName(msg, off)
		if err != nil || n+4 > len(msg) {
			return nil, errors.New("dns: bad question")
		}
		m.Question = append(m.Question, Question{name, binary.BigEndian.Uint16(msg[n:]), binary.BigEndian.Uint16(msg[n+2:])})
		off = n + 4
	}
	for sec := 1; sec < 4; sec++ {
		for i := 0; i < counts[sec]; i++ {
			start := off
			name, n, err := readName(msg, off)
			if err != nil || n+10 > len(msg) {
				return nil, errors.New("dns: bad record")
			}
			r := ParsedRR{Name: name, Type: binary.BigEndian.Uint16(msg[n:]), Class: binary.BigEndian.Uint16(msg[n+2:]),
				TTL: binary.BigEndian.Uint32(msg[n+4:])}
			l := int(binary.BigEndian.Uint16(msg[n+8:]))
			if n+10+l > len(msg) {
				return nil, errors.New("dns: truncated record")
			}
			r.Data = msg[n+10 : n+10+l]
			off = n + 10 + l
			switch {
			case sec == 3 && r.Type == TypeTSIG:
				if i != counts[3]-1 || off != len(msg) {
					return nil, errors.New("dns: TSIG must be the last record")
				}
				t, err := parseTSIG(msg, n+10, l)
				if err != nil {
					return nil, err
				}
				t.KeyName, t.Offset = name, start
				m.TSIG = t
			case sec == 1 && m.Opcode == OpQuery, sec == 2 && m.Opcode == OpUpdate:
				m.Answers = append(m.Answers, r)
			}
		}
	}
	return m, nil
}

func parseTSIG(msg []byte, off, l int) (*TSIGRecord, error) {
	end := off + l
	alg, n, err := readName(msg, off)
	if err != nil || n+10 > end {
		return nil, errors.New("dns: bad TSIG")
	}
	t := &TSIGRecord{Algorithm: alg}
	b := msg[n:]
	t.Signed = uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5])
	t.Fudge = binary.BigEndian.Uint16(b[6:])
	ms := int(binary.BigEndian.Uint16(b[8:]))
	p := n + 10
	if p+ms+6 > end {
		return nil, errors.New("dns: bad TSIG")
	}
	t.MAC = msg[p : p+ms]
	p += ms
	t.OrigID = binary.BigEndian.Uint16(msg[p:])
	t.Error = binary.BigEndian.Uint16(msg[p+2:])
	ol := int(binary.BigEndian.Uint16(msg[p+4:]))
	if p+6+ol != end {
		return nil, errors.New("dns: bad TSIG")
	}
	t.Other = msg[p+6 : end]
	return t, nil
}

// ---- transport ----

// Exchange sends msg over TCP to server (host:port) and reads one reply.
func Exchange(ctx context.Context, server string, msg []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	} else {
		c.SetDeadline(time.Now().Add(20 * time.Second))
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

var rcodes = map[int]string{1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN",
	7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE"}

// Update sends a signed UPDATE to server and checks the signed answer.
// k may be nil for servers that accept unsigned updates (not recommended).
func Update(ctx context.Context, server, zone string, k *Key, updates []RR) error {
	id := newID()
	msg, err := UpdateMessage(id, zone, updates)
	if err != nil {
		return err
	}
	var mac []byte
	if k != nil {
		if msg, mac, err = Sign(msg, k, nil, time.Now()); err != nil {
			return err
		}
	}
	resp, err := Exchange(ctx, server, msg)
	if err != nil {
		return fmt.Errorf("dns update to %s: %w", server, err)
	}
	m, err := Parse(resp)
	if err != nil {
		return err
	}
	if m.ID != id || !m.Response {
		return errors.New("dns: the answer does not match the update")
	}
	if k != nil && m.TSIG != nil {
		if _, _, err := Verify(resp, k, mac, time.Now()); err != nil {
			return err
		}
	} else if k != nil && m.Rcode == 0 {
		return errors.New("dns: the server's answer is not signed")
	}
	if m.Rcode != 0 {
		name := rcodes[m.Rcode]
		if name == "" {
			name = fmt.Sprintf("rcode %d", m.Rcode)
		}
		if m.Rcode == 9 || m.Rcode == 5 {
			name += " (check the TSIG key and the server's update-policy for this zone)"
		}
		return fmt.Errorf("dns update to %s: %s", server, name)
	}
	return nil
}

// AddTXT adds a TXT record; DeleteTXT removes exactly that record.
func AddTXT(ctx context.Context, server, zone string, k *Key, name, value string, ttl uint32) error {
	return Update(ctx, server, zone, k, []RR{{Name: name, Type: TypeTXT, Class: ClassIN, TTL: ttl, Data: TXTData(value)}})
}

func DeleteTXT(ctx context.Context, server, zone string, k *Key, name, value string) error {
	return Update(ctx, server, zone, k, []RR{{Name: name, Type: TypeTXT, Class: ClassNON, Data: TXTData(value)}})
}

// TXTStrings decodes TXT RDATA into its joined value.
func TXTStrings(data []byte) string {
	var sb strings.Builder
	for len(data) > 0 {
		l := int(data[0])
		if 1+l > len(data) {
			break
		}
		sb.Write(data[1 : 1+l])
		data = data[1+l:]
	}
	return sb.String()
}
