package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/quic-go/quic-go/quicvarint"
)

// The server name of a QUIC connection, from the client's first Initial
// packets. Their keys derive from the destination connection ID sent in the
// clear (RFC 9001 §5.2; QUIC v2: RFC 9369), so anyone on the path can read the
// ClientHello in their CRYPTO frames - here, the relay.

type quicVersion struct {
	salt        []byte
	prefix      string // of the key labels
	initialType byte   // long header packet type bits of an Initial
}

var quicVersions = map[uint32]quicVersion{
	0x00000001: {[]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}, "quic ", 0},
	0x6b3343cf: {[]byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}, "quicv2 ", 1},
}

// expandLabel is TLS 1.3's HKDF-Expand-Label with an empty context.
func expandLabel(secret []byte, label string, length int) []byte {
	label = "tls13 " + label
	info := append(binary.BigEndian.AppendUint16(nil, uint16(length)), byte(len(label)))
	info = append(append(info, label...), 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), length)
	return out
}

// initialKeys are the client's Initial packet protection keys for a connection ID.
func initialKeys(v quicVersion, dcid []byte) (aead cipher.AEAD, iv []byte, hp cipher.Block) {
	initial, _ := hkdf.Extract(sha256.New, dcid, v.salt)
	client := expandLabel(initial, "client in", 32)
	key, _ := aes.NewCipher(expandLabel(client, v.prefix+"key", 16))
	aead, _ = cipher.NewGCM(key)
	hp, _ = aes.NewCipher(expandLabel(client, v.prefix+"hp", 16))
	return aead, expandLabel(client, v.prefix+"iv", 12), hp
}

type cryptoData struct {
	offset uint64
	data   []byte
}

// quicHello collects the CRYPTO data of a client's Initial packets, in any
// order and across packets, up to helloLimit bytes.
type quicHello struct {
	crypto   []cryptoData
	size     int
	initials int
}

// add reads one datagram of the client's. done: the server name is known (""
// for none), or the flow is not one this can read (its first datagram holds no
// QUIC v1/v2 client Initial that decrypts, or no ClientHello); more datagrams
// will not help.
func (h *quicHello) add(datagram []byte) (name string, done bool) {
	for d := datagram; len(d) > 0 && d[0]&0x80 != 0; {
		length, initial, ok := h.packet(d)
		if !ok {
			break
		}
		if initial {
			h.initials++
		}
		d = d[length:]
	}
	if h.initials == 0 {
		return "", true
	}
	return h.hello()
}

// packet reads one long header packet: its length, and whether it was a
// client Initial that decrypted.
func (h *quicHello) packet(d []byte) (length int, initial, ok bool) {
	if len(d) < 7 {
		return 0, false, false
	}
	v, known := quicVersions[binary.BigEndian.Uint32(d[1:5])]
	if !known {
		return 0, false, false
	}
	p := 5
	dcid, p, ok := field(d, p)
	if !ok || len(dcid) > 20 {
		return 0, false, false
	}
	if _, p, ok = field(d, p); !ok {
		return 0, false, false
	}
	isInitial := d[0]>>4&3 == v.initialType
	if isInitial {
		tokenLength, n, err := quicvarint.Parse(d[p:])
		if err != nil || tokenLength > uint64(len(d)) {
			return 0, false, false
		}
		p += n + int(tokenLength)
	}
	if p > len(d) {
		return 0, false, false
	}
	size, n, err := quicvarint.Parse(d[p:])
	if err != nil || size > uint64(len(d)-p-n) {
		return 0, false, false
	}
	pnOffset := p + n
	end := pnOffset + int(size)
	if !isInitial {
		return end, false, true
	}
	if pnOffset+4+16 > end {
		return 0, false, false
	}
	aead, iv, hp := initialKeys(v, dcid)
	mask := make([]byte, 16)
	hp.Encrypt(mask, d[pnOffset+4:pnOffset+20])
	header := slices.Clone(d[:pnOffset+4]) // the datagram itself is forwarded as it is
	header[0] ^= mask[0] & 0x0f
	pnLength := int(header[0]&3) + 1
	header = header[:pnOffset+pnLength]
	var pn uint64
	for i := range pnLength {
		header[pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(header[pnOffset+i])
	}
	nonce := slices.Clone(iv)
	for i := range 8 {
		nonce[4+i] ^= byte(pn >> (56 - 8*i))
	}
	payload, err := aead.Open(nil, nonce, d[pnOffset+pnLength:end], header)
	if err != nil {
		return 0, false, false
	}
	return end, h.frames(payload), true
}

// field reads a one-byte length and as many bytes.
func field(d []byte, p int) ([]byte, int, bool) {
	if p >= len(d) || p+1+int(d[p]) > len(d) {
		return nil, p, false
	}
	return d[p+1 : p+1+int(d[p])], p + 1 + int(d[p]), true
}

// frames keeps the CRYPTO data of an Initial's payload; false: a frame that
// has no place there.
func (h *quicHello) frames(b []byte) bool {
	values := func(count int) bool {
		for range count {
			_, n, err := quicvarint.Parse(b)
			if err != nil {
				return false
			}
			b = b[n:]
		}
		return true
	}
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		switch kind {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			if !values(2) {
				return false
			}
			ranges, n, err := quicvarint.Parse(b)
			if err != nil || ranges > uint64(len(b)) {
				return false
			}
			b = b[n:]
			if !values(1+2*int(ranges)) || kind == 0x03 && !values(3) {
				return false
			}
		case 0x06: // CRYPTO
			offset, n, err := quicvarint.Parse(b)
			if err != nil {
				return false
			}
			b = b[n:]
			size, n, err := quicvarint.Parse(b)
			if err != nil || size > uint64(len(b)-n) {
				return false
			}
			data := b[n : n+int(size)]
			b = b[n+int(size):]
			if offset+size > helloLimit || h.size+len(data) > 4*helloLimit {
				return false
			}
			h.crypto = append(h.crypto, cryptoData{offset, data})
			h.size += len(data)
		default:
			return false
		}
	}
	return true
}

// hello: the server name once the ClientHello is complete.
func (h *quicHello) hello() (name string, done bool) {
	var stream []byte
	for grown := true; grown; {
		grown = false
		for _, c := range h.crypto {
			if c.offset <= uint64(len(stream)) && c.offset+uint64(len(c.data)) > uint64(len(stream)) {
				stream = append(stream, c.data[uint64(len(stream))-c.offset:]...)
				grown = true
			}
		}
	}
	if len(stream) < 4 {
		return "", false
	}
	size := 4 + (int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3]))
	if stream[0] != 1 || size > helloLimit-5 {
		return "", true // not a ClientHello, or one larger than any real one
	}
	if len(stream) < size {
		return "", false
	}
	// crypto/tls reads it from a TLS record, as over TCP.
	record := append([]byte{22, 3, 1, byte(size >> 8), byte(size)}, stream[:size]...)
	name, _ = clientHello(bytes.NewReader(record))
	return name, true
}
