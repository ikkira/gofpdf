package gofpdf

import (
	"bytes"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestEncryptedInfoStringsDecrypt(t *testing.T) {
	pdf := New("P", "mm", "A4", "")
	pdf.AddPage()
	pdf.SetFont("Helvetica", "", 12)
	pdf.Cell(40, 10, "hello")
	pdf.SetTitle("QLE Test Report", false)
	pdf.SetSubject("Formal", false)
	pdf.SetKeywords("QLE-Formal", false)
	pdf.SetProtection(CnProtectPrint, "", "owner-password")

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()

	infoObj, encKey := mustPDFEncryptKey(t, raw)
	plain := map[string]string{
		"Title":    decryptPDFLiteral(t, raw, infoObj, encKey, "Title"),
		"Subject":  decryptPDFLiteral(t, raw, infoObj, encKey, "Subject"),
		"Keywords": decryptPDFLiteral(t, raw, infoObj, encKey, "Keywords"),
		"Producer": decryptPDFLiteral(t, raw, infoObj, encKey, "Producer"),
	}
	prod := plain["Producer"]
	if strings.HasPrefix(prod, "\xfe\xff") {
		prod = utf16BE(prod[2:])
	}
	if !strings.HasPrefix(prod, "FPDF") {
		t.Fatalf("Producer=%q", plain["Producer"])
	}
	if plain["Title"] != "QLE Test Report" {
		t.Fatalf("Title=%q", plain["Title"])
	}
	if plain["Subject"] != "Formal" {
		t.Fatalf("Subject=%q", plain["Subject"])
	}
	if plain["Keywords"] != "QLE-Formal" {
		t.Fatalf("Keywords=%q", plain["Keywords"])
	}
}

func utf16BE(b string) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return string(utf16.Decode(u))
}

func mustPDFEncryptKey(t *testing.T, raw []byte) (infoObj uint32, encKey []byte) {
	t.Helper()
	infoRe := regexp.MustCompile(`/Info\s+(\d+)\s+0\s+R`)
	m := infoRe.FindSubmatch(raw)
	if m == nil {
		t.Fatal("missing /Info")
	}
	var n uint32
	for _, c := range m[1] {
		n = n*10 + uint32(c-'0')
	}

	o := extractPDFLiteral(t, raw, "O")
	pRe := regexp.MustCompile(`/P\s+(-?\d+)`)
	pm := pRe.FindSubmatch(raw)
	if pm == nil {
		t.Fatal("missing /P")
	}
	var pVal int32
	neg := false
	i := 0
	if pm[1][0] == '-' {
		neg = true
		i = 1
	}
	for ; i < len(pm[1]); i++ {
		pVal = pVal*10 + int32(pm[1][i]-'0')
	}
	if neg {
		pVal = -pVal
	}

	padding := []byte{
		0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41,
		0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
		0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
		0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
	}
	buf := append([]byte{}, padding...)
	buf = append(buf, o...)
	var pbuf [4]byte
	binary.LittleEndian.PutUint32(pbuf[:], uint32(pVal))
	buf = append(buf, pbuf[:]...)
	sum := md5.Sum(buf)
	return n, sum[0:5]
}

func decryptPDFLiteral(t *testing.T, raw []byte, obj uint32, fileKey []byte, key string) string {
	t.Helper()
	enc := extractPDFLiteral(t, raw, key)
	var nbuf [8]byte
	binary.LittleEndian.PutUint32(nbuf[:], obj)
	sum := md5.Sum(append(append([]byte{}, fileKey...), nbuf[0], nbuf[1], nbuf[2], 0, 0))
	c, err := rc4.NewCipher(sum[0:10])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(enc))
	c.XORKeyStream(out, enc)
	return string(out)
}

func extractPDFLiteral(t *testing.T, raw []byte, key string) []byte {
	t.Helper()
	needle := []byte("/" + key + " (")
	i := bytes.Index(raw, needle)
	if i < 0 {
		// Encrypt dict uses /O ( and /U (
		needle = []byte("/" + key + "(")
		i = bytes.Index(raw, needle)
		if i < 0 {
			t.Fatalf("missing /%s", key)
		}
		i += len(needle) - 1
	} else {
		i += len(needle) - 1
	}
	if raw[i] != '(' {
		t.Fatalf("/%s not a literal", key)
	}
	i++
	var out []byte
	for i < len(raw) {
		c := raw[i]
		if c == '\\' && i+1 < len(raw) {
			out = append(out, raw[i+1])
			i += 2
			continue
		}
		if c == ')' {
			return out
		}
		out = append(out, c)
		i++
	}
	t.Fatalf("unterminated /%s", key)
	return nil
}
