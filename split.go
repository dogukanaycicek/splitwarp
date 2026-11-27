package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const (
	tlsHandshake      = 0x16
	maxTLSRecord      = 16384 + 2048
	firstDataWait     = 3 * time.Second
	splitPause        = 10 * time.Millisecond
	clientHelloMsgTyp = 1
)

// readFirst reads the first TLS record the client sends (its ClientHello). If the stream
// is not TLS it returns whatever arrived first, unchanged. If the client sends nothing
// for a while (a protocol where the server talks first) it returns no data.
func readFirst(client net.Conn, r io.Reader) (data []byte, isTLS bool, err error) {
	_ = client.SetReadDeadline(time.Now().Add(firstDataWait))
	defer client.SetReadDeadline(time.Time{})

	hdr := make([]byte, 5)
	n, err := io.ReadFull(r, hdr)
	if err != nil {
		if n > 0 {
			return hdr[:n], false, nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if hdr[0] != tlsHandshake {
		return hdr, false, nil
	}
	length := int(binary.BigEndian.Uint16(hdr[3:5]))
	if length == 0 || length > maxTLSRecord {
		return hdr, false, nil
	}
	rec := make([]byte, 5+length)
	copy(rec, hdr)
	if _, err := io.ReadFull(r, rec[5:]); err != nil {
		return nil, false, err
	}
	return rec, true, nil
}

// writeSplitClientHello sends a ClientHello record as two TLS records, cut in the middle
// of the server name, and in two separate TCP segments. The server reassembles them as
// TLS allows; a filter that looks for the whole name in one packet or one record does not
// see it.
func writeSplitClientHello(w net.Conn, record []byte) error {
	hdr, body := record[:5], record[5:]
	cut := len(body) / 2
	if start, end, ok := findSNI(body); ok && end-start >= 2 {
		cut = start + (end-start)/2
	}
	if tc, ok := w.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if _, err := w.Write(tlsRecord(hdr, body[:cut])); err != nil {
		return err
	}
	time.Sleep(splitPause)
	_, err := w.Write(tlsRecord(hdr, body[cut:]))
	return err
}

func tlsRecord(hdr, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0], out[1], out[2] = hdr[0], hdr[1], hdr[2]
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

const (
	extServerName        = 0
	extSupportedVersions = 43
	tls13                = 0x0304
)

// eachExtension calls fn for every extension of a ClientHello (isClient) or ServerHello
// handshake message, with the extension data's bounds in b. fn returns false to stop.
func eachExtension(b []byte, isClient bool, fn func(typ uint16, start, end int) bool) bool {
	wantType := byte(2) // server_hello
	if isClient {
		wantType = clientHelloMsgTyp
	}
	if len(b) < 4 || b[0] != wantType {
		return false
	}
	pos := 4 + 2 + 32 // handshake header, legacy_version, random
	if pos+1 > len(b) {
		return false
	}
	pos += 1 + int(b[pos]) // session_id
	if isClient {
		if pos+2 > len(b) {
			return false
		}
		pos += 2 + int(binary.BigEndian.Uint16(b[pos:])) // cipher_suites
		if pos+1 > len(b) {
			return false
		}
		pos += 1 + int(b[pos]) // compression_methods
	} else {
		pos += 2 + 1 // cipher_suite, compression_method
	}
	if pos+2 > len(b) {
		return false
	}
	extEnd := min(pos+2+int(binary.BigEndian.Uint16(b[pos:])), len(b))
	pos += 2
	for pos+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[pos:])
		data := pos + 4
		end := data + int(binary.BigEndian.Uint16(b[pos+2:]))
		if end > extEnd {
			return false
		}
		if !fn(typ, data, end) {
			return true
		}
		pos = end
	}
	return true
}

// findSNI returns where the server name sits inside a ClientHello handshake message.
func findSNI(b []byte) (start, end int, ok bool) {
	eachExtension(b, true, func(typ uint16, s, e int) bool {
		if typ != extServerName {
			return true
		}
		// list length (2), name type (1), name length (2), name
		if e-s < 5 || b[s+2] != 0 {
			return false
		}
		n := int(binary.BigEndian.Uint16(b[s+3:]))
		if s+5+n <= e {
			start, end, ok = s+5, s+5+n, true
		}
		return false
	})
	return start, end, ok
}

// offersTLS13 reports whether a ClientHello offers TLS 1.3.
func offersTLS13(b []byte) bool {
	found := false
	eachExtension(b, true, func(typ uint16, s, e int) bool {
		if typ != extSupportedVersions {
			return true
		}
		if s < e {
			for i := s + 1; i+1 < e; i += 2 { // 1-byte length, then 2-byte versions
				if binary.BigEndian.Uint16(b[i:]) == tls13 {
					found = true
				}
			}
		}
		return false
	})
	return found
}

// choseTLS13 reports whether a ServerHello selected TLS 1.3.
func choseTLS13(b []byte) bool {
	found := false
	eachExtension(b, false, func(typ uint16, s, e int) bool {
		if typ == extSupportedVersions && e-s == 2 && binary.BigEndian.Uint16(b[s:]) == tls13 {
			found = true
			return false
		}
		return true
	})
	return found
}
