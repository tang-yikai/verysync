package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

// msgExt represents a msgpack extension value. The verysync setting.dat files
// tested so far contain no extensions, but preserving them keeps the codec
// honest for future config versions.
type msgExt struct {
	Type int8
	Data []byte
}

type msgReader struct {
	b   []byte
	pos int
}

func (r *msgReader) readByte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, errors.New("msgpack: truncated value")
	}
	c := r.b[r.pos]
	r.pos++
	return c, nil
}

func (r *msgReader) readN(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, errors.New("msgpack: truncated value")
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v, nil
}

func (r *msgReader) readUint(n int) (uint64, error) {
	b, err := r.readN(n)
	if err != nil {
		return 0, err
	}
	switch n {
	case 1:
		return uint64(b[0]), nil
	case 2:
		return uint64(binary.BigEndian.Uint16(b)), nil
	case 4:
		return uint64(binary.BigEndian.Uint32(b)), nil
	case 8:
		return binary.BigEndian.Uint64(b), nil
	default:
		return 0, fmt.Errorf("msgpack: bad integer width %d", n)
	}
}

func decodeMsgpack(b []byte) (any, error) {
	r := &msgReader{b: b}
	v, err := r.decodeValue()
	if err != nil {
		return nil, err
	}
	if r.pos != len(b) {
		return nil, fmt.Errorf("msgpack: %d trailing bytes", len(b)-r.pos)
	}
	return v, nil
}

func (r *msgReader) readLen(code byte) (uint64, error) {
	switch code {
	case 0xc4, 0xd9, 0xc7:
		return r.readUint(1)
	case 0xc5, 0xda, 0xdc, 0xde, 0xc8:
		return r.readUint(2)
	case 0xc6, 0xdb, 0xdd, 0xdf, 0xc9:
		return r.readUint(4)
	}
	return 0, fmt.Errorf("msgpack: not a length code 0x%02x", code)
}

func (r *msgReader) decodeValue() (any, error) {
	c, err := r.readByte()
	if err != nil {
		return nil, err
	}
	switch {
	case c <= 0x7f:
		return int64(c), nil
	case c >= 0x80 && c <= 0x8f:
		return r.decodeMap(int(c & 0x0f))
	case c >= 0x90 && c <= 0x9f:
		return r.decodeArray(int(c & 0x0f))
	case c >= 0xa0 && c <= 0xbf:
		b, err := r.readN(int(c & 0x1f))
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case c >= 0xe0:
		return int64(int8(c)), nil
	}
	switch c {
	case 0xc0:
		return nil, nil
	case 0xc1:
		return nil, errors.New("msgpack: reserved code 0xc1")
	case 0xc2:
		return false, nil
	case 0xc3:
		return true, nil
	case 0xc4, 0xc5, 0xc6:
		n, err := r.readLen(c)
		if err != nil {
			return nil, err
		}
		b, err := r.readN(int(n))
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	case 0xc7, 0xc8, 0xc9:
		n, err := r.readLen(c)
		if err != nil {
			return nil, err
		}
		t, err := r.readByte()
		if err != nil {
			return nil, err
		}
		b, err := r.readN(int(n))
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return msgExt{Type: int8(t), Data: out}, nil
	case 0xca:
		n, err := r.readUint(4)
		if err != nil {
			return nil, err
		}
		return float64(math.Float32frombits(uint32(n))), nil
	case 0xcb:
		n, err := r.readUint(8)
		if err != nil {
			return nil, err
		}
		return math.Float64frombits(n), nil
	case 0xcc, 0xcd, 0xce, 0xcf:
		width := map[byte]int{0xcc: 1, 0xcd: 2, 0xce: 4, 0xcf: 8}[c]
		return r.readUint(width)
	case 0xd0:
		n, err := r.readUint(1)
		if err != nil {
			return nil, err
		}
		return int64(int8(n)), nil
	case 0xd1:
		n, err := r.readUint(2)
		if err != nil {
			return nil, err
		}
		return int64(int16(n)), nil
	case 0xd2:
		n, err := r.readUint(4)
		if err != nil {
			return nil, err
		}
		return int64(int32(n)), nil
	case 0xd3:
		n, err := r.readUint(8)
		if err != nil {
			return nil, err
		}
		return int64(n), nil
	case 0xd4, 0xd5, 0xd6, 0xd7, 0xd8:
		n := map[byte]int{0xd4: 1, 0xd5: 2, 0xd6: 4, 0xd7: 8, 0xd8: 16}[c]
		t, err := r.readByte()
		if err != nil {
			return nil, err
		}
		b, err := r.readN(n)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return msgExt{Type: int8(t), Data: out}, nil
	case 0xd9, 0xda, 0xdb:
		n, err := r.readLen(c)
		if err != nil {
			return nil, err
		}
		b, err := r.readN(int(n))
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 0xdc, 0xdd:
		n, err := r.readLen(c)
		if err != nil {
			return nil, err
		}
		return r.decodeArray(int(n))
	case 0xde, 0xdf:
		n, err := r.readLen(c)
		if err != nil {
			return nil, err
		}
		return r.decodeMap(int(n))
	}
	return nil, fmt.Errorf("msgpack: unsupported code 0x%02x", c)
}

func (r *msgReader) decodeArray(n int) (any, error) {
	if n < 0 || n > len(r.b)-r.pos {
		return nil, errors.New("msgpack: array length exceeds remaining input")
	}
	out := make([]any, n)
	for i := 0; i < n; i++ {
		v, err := r.decodeValue()
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (r *msgReader) decodeMap(n int) (any, error) {
	if n < 0 || n > len(r.b)-r.pos {
		return nil, errors.New("msgpack: map length exceeds remaining input")
	}
	out := make(map[string]any, n)
	for i := 0; i < n; i++ {
		k, err := r.decodeValue()
		if err != nil {
			return nil, err
		}
		ks, ok := k.(string)
		if !ok {
			if kb, okb := k.([]byte); okb {
				ks = string(kb)
			} else {
				return nil, fmt.Errorf("msgpack: non-string map key %T", k)
			}
		}
		v, err := r.decodeValue()
		if err != nil {
			return nil, err
		}
		out[ks] = v
	}
	return out, nil
}

func encodeMsgpack(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeMsgpack(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeMsgpack(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteByte(0xc0)
	case bool:
		if x {
			buf.WriteByte(0xc3)
		} else {
			buf.WriteByte(0xc2)
		}
	case string:
		writeStr(buf, x)
	case []byte:
		writeBin(buf, x)
	case int:
		writeSignedOrUnsigned(buf, int64(x))
	case int8:
		writeSignedOrUnsigned(buf, int64(x))
	case int16:
		writeSignedOrUnsigned(buf, int64(x))
	case int32:
		writeSignedOrUnsigned(buf, int64(x))
	case int64:
		writeSignedOrUnsigned(buf, x)
	case uint:
		writeUint(buf, uint64(x))
	case uint8:
		writeUint(buf, uint64(x))
	case uint16:
		writeUint(buf, uint64(x))
	case uint32:
		writeUint(buf, uint64(x))
	case uint64:
		writeUint(buf, x)
	case float32:
		writeFloat64(buf, float64(x))
	case float64:
		writeFloat64(buf, x)
	case []any:
		writeArrayHeader(buf, len(x))
		for _, e := range x {
			if err := writeMsgpack(buf, e); err != nil {
				return err
			}
		}
	case map[string]any:
		writeMapHeader(buf, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeStr(buf, k)
			if err := writeMsgpack(buf, x[k]); err != nil {
				return err
			}
		}
	case msgExt:
		writeExt(buf, x.Type, x.Data)
	default:
		return fmt.Errorf("msgpack: unsupported Go type %T", v)
	}
	return nil
}

func writeStr(buf *bytes.Buffer, s string) {
	n := len(s)
	switch {
	case n <= 31:
		buf.WriteByte(0xa0 | byte(n))
	case n <= 0xff:
		buf.WriteByte(0xd9)
		buf.WriteByte(byte(n))
	case n <= 0xffff:
		buf.WriteByte(0xda)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		buf.Write(b[:])
	default:
		buf.WriteByte(0xdb)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		buf.Write(b[:])
	}
	buf.WriteString(s)
}

func writeBin(buf *bytes.Buffer, b []byte) {
	n := len(b)
	switch {
	case n <= 0xff:
		buf.WriteByte(0xc4)
		buf.WriteByte(byte(n))
	case n <= 0xffff:
		buf.WriteByte(0xc5)
		var h [2]byte
		binary.BigEndian.PutUint16(h[:], uint16(n))
		buf.Write(h[:])
	default:
		buf.WriteByte(0xc6)
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(n))
		buf.Write(h[:])
	}
	buf.Write(b)
}

func writeExt(buf *bytes.Buffer, typ int8, data []byte) {
	switch len(data) {
	case 1:
		buf.WriteByte(0xd4)
		buf.WriteByte(byte(typ))
	case 2:
		buf.WriteByte(0xd5)
		buf.WriteByte(byte(typ))
	case 4:
		buf.WriteByte(0xd6)
		buf.WriteByte(byte(typ))
	case 8:
		buf.WriteByte(0xd7)
		buf.WriteByte(byte(typ))
	case 16:
		buf.WriteByte(0xd8)
		buf.WriteByte(byte(typ))
	default:
		n := len(data)
		switch {
		case n <= 0xff:
			buf.WriteByte(0xc7)
			buf.WriteByte(byte(n))
		case n <= 0xffff:
			buf.WriteByte(0xc8)
			var h [2]byte
			binary.BigEndian.PutUint16(h[:], uint16(n))
			buf.Write(h[:])
		default:
			buf.WriteByte(0xc9)
			var h [4]byte
			binary.BigEndian.PutUint32(h[:], uint32(n))
			buf.Write(h[:])
		}
		buf.WriteByte(byte(typ))
	}
	buf.Write(data)
}

func writeArrayHeader(buf *bytes.Buffer, n int) {
	switch {
	case n <= 15:
		buf.WriteByte(0x90 | byte(n))
	case n <= 0xffff:
		buf.WriteByte(0xdc)
		var h [2]byte
		binary.BigEndian.PutUint16(h[:], uint16(n))
		buf.Write(h[:])
	default:
		buf.WriteByte(0xdd)
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(n))
		buf.Write(h[:])
	}
}

func writeMapHeader(buf *bytes.Buffer, n int) {
	switch {
	case n <= 15:
		buf.WriteByte(0x80 | byte(n))
	case n <= 0xffff:
		buf.WriteByte(0xde)
		var h [2]byte
		binary.BigEndian.PutUint16(h[:], uint16(n))
		buf.Write(h[:])
	default:
		buf.WriteByte(0xdf)
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(n))
		buf.Write(h[:])
	}
}

func writeSignedOrUnsigned(buf *bytes.Buffer, v int64) {
	if v >= 0 {
		writeUint(buf, uint64(v))
		return
	}
	switch {
	case v >= -32:
		buf.WriteByte(byte(0xe0 + (v + 32)))
	case v >= math.MinInt8:
		buf.WriteByte(0xd0)
		buf.WriteByte(byte(int8(v)))
	case v >= math.MinInt16:
		buf.WriteByte(0xd1)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(int16(v)))
		buf.Write(b[:])
	case v >= math.MinInt32:
		buf.WriteByte(0xd2)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(int32(v)))
		buf.Write(b[:])
	default:
		buf.WriteByte(0xd3)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(v))
		buf.Write(b[:])
	}
}

func writeUint(buf *bytes.Buffer, v uint64) {
	switch {
	case v <= 0x7f:
		buf.WriteByte(byte(v))
	case v <= 0xff:
		buf.WriteByte(0xcc)
		buf.WriteByte(byte(v))
	case v <= 0xffff:
		buf.WriteByte(0xcd)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v))
		buf.Write(b[:])
	case v <= 0xffffffff:
		buf.WriteByte(0xce)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		buf.Write(b[:])
	default:
		buf.WriteByte(0xcf)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		buf.Write(b[:])
	}
}

func writeFloat64(buf *bytes.Buffer, v float64) {
	buf.WriteByte(0xcb)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], math.Float64bits(v))
	buf.Write(b[:])
}
