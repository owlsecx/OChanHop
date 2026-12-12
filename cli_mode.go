package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OChanHop [ACTION] [OPTIONS]             (no arguments = interactive menu)")
	u.P("DEFENSIVE / planning: analyses a stored site-survey CSV; never keys a radio.")
	u.H("Actions")
	u.F("--analyze FILE", "Analyze a site-survey CSV (default)")
	u.F("--channels", "Print the 2.4/5/6 GHz channel maps")
	u.F("--regdomains", "Print the regulatory-domain reference")
	u.F("--demo", "Analyze a synthetic survey")
	u.F("--domain CODE", "Regulatory domain for compliance (US/EU/JP/…)")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		analyzeF, saveFile, domain                       string
		doChan, doReg, doDemo, jsonOut, noCol, ver, help bool
	)
	fs.StringVar(&analyzeF, "analyze", "", "")
	fs.StringVar(&domain, "domain", "", "")
	fs.BoolVar(&doChan, "channels", false, "")
	fs.BoolVar(&doReg, "regdomains", false, "")
	fs.BoolVar(&doDemo, "demo", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	switch {
	case doChan:
		r := channelMapReport()
		if jsonOut {
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		r.Print()
		return 0
	case doReg:
		r := regDomainReport()
		if jsonOut {
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		r.Print()
		return 0
	case doDemo:
		return cliFinish(analyzeReport("", true, firstNonEmpty(strings.ToUpper(domain), CFG.Domain)), nil, jsonOut, saveFile)
	default:
		target := analyzeF
		if target == "" && len(pos) > 0 {
			target = pos[0]
		}
		if target == "" {
			return cliFail("no input (try --analyze FILE, --channels, --regdomains or --demo)")
		}
		return cliFinish(analyzeReport(cleanPath(target), false, firstNonEmpty(strings.ToUpper(domain), CFG.Domain)), nil, jsonOut, saveFile)
	}
}

func vlen(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

type engFinding struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Sev   string   `json:"severity"`
	Desc  string   `json:"description"`
	Loc   string   `json:"location"`
	Mitre []string `json:"mitre"`
	Rec   string   `json:"recommendation"`
	Score int      `json:"score"`
}

type Table struct {
	Title   string     `json:"title"`
	Headers []string   `json:"headers"`
	Rows    [][]string `json:"rows"`
}

type KV struct {
	K string `json:"key"`
	V string `json:"value"`
}

type engReport struct {
	Tool      string       `json:"tool"`
	Version   string       `json:"version"`
	Category  string       `json:"category"`
	Generated string       `json:"generated"`
	Source    string       `json:"source"`
	Grade     string       `json:"grade"`
	Score     int          `json:"score"`
	Stats     []KV         `json:"stats"`
	Tables    []Table      `json:"tables"`
	Findings  []engFinding `json:"findings"`
	Notes     []string     `json:"notes"`
}

func (r *engReport) add(f engFinding) {
	if f.ID == "" {
		f.ID = fmt.Sprintf("%s-%03d", shortTool(), len(r.Findings)+1)
	}
	if f.Score == 0 {
		f.Score = sevRank(f.Sev) * 20
	}
	r.Findings = append(r.Findings, f)
}

func (r *engReport) stat(k, v string) { r.Stats = append(r.Stats, KV{k, v}) }

func (r *engReport) note(s string) { r.Notes = append(r.Notes, s) }

func (r *engReport) addTable(t Table) { r.Tables = append(r.Tables, t) }

func shortTool() string {
	s := appName
	if len(s) <= 6 {
		return strings.ToUpper(s)
	}
	return strings.ToUpper(s[:6])
}

func (r *engReport) grade() {
	total := 0
	worst := 0
	for _, f := range r.Findings {
		total += sevRank(f.Sev)
		if sevRank(f.Sev) > worst {
			worst = sevRank(f.Sev)
		}
	}
	// Penalty model: weighted by severity density and worst-case.
	pen := total*6 + worst*12
	score := 100 - pen
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	r.Score = score
	r.Grade = gradeLetter(score)
}

func gradeLetter(score int) string {
	switch {
	case score >= 97:
		return "A+"
	case score >= 93:
		return "A"
	case score >= 90:
		return "A-"
	case score >= 87:
		return "B+"
	case score >= 83:
		return "B"
	case score >= 80:
		return "B-"
	case score >= 77:
		return "C+"
	case score >= 73:
		return "C"
	case score >= 70:
		return "C-"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func engNewReport(src string) *engReport {
	return &engReport{
		Tool:      appName,
		Version:   appVersion,
		Category:  "OWireless",
		Generated: time.Now().Format("2006-01-02 15:04:05 -0700"),
		Source:    src,
	}
}

type bitReader struct {
	data []byte
	pos  int // bit position
}

func newBitReader(b []byte) *bitReader { return &bitReader{data: b} }

func (br *bitReader) remaining() int { return len(br.data)*8 - br.pos }

func (br *bitReader) bit() int {
	if br.pos >= len(br.data)*8 {
		return 0
	}
	byteIdx := br.pos / 8
	bitIdx := 7 - uint(br.pos%8)
	br.pos++
	return int((br.data[byteIdx] >> bitIdx) & 1)
}

func (br *bitReader) bits(n int) uint64 {
	var v uint64
	for i := 0; i < n; i++ {
		v = (v << 1) | uint64(br.bit())
	}
	return v
}

func (br *bitReader) align() {
	if br.pos%8 != 0 {
		br.pos += 8 - (br.pos % 8)
	}
}

type byteCursor struct {
	b   []byte
	off int
	err error
}

func newCursor(b []byte) *byteCursor { return &byteCursor{b: b} }

func (c *byteCursor) rem() int { return len(c.b) - c.off }

func (c *byteCursor) u8() uint8 {
	if c.off+1 > len(c.b) {
		c.err = errors.New("eof u8")
		return 0
	}
	v := c.b[c.off]
	c.off++
	return v
}

func (c *byteCursor) u16le() uint16 {
	if c.off+2 > len(c.b) {
		c.err = errors.New("eof u16")
		return 0
	}
	v := binary.LittleEndian.Uint16(c.b[c.off:])
	c.off += 2
	return v
}

func (c *byteCursor) u16be() uint16 {
	if c.off+2 > len(c.b) {
		c.err = errors.New("eof u16be")
		return 0
	}
	v := binary.BigEndian.Uint16(c.b[c.off:])
	c.off += 2
	return v
}

func (c *byteCursor) u32le() uint32 {
	if c.off+4 > len(c.b) {
		c.err = errors.New("eof u32")
		return 0
	}
	v := binary.LittleEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v
}

func (c *byteCursor) u32be() uint32 {
	if c.off+4 > len(c.b) {
		c.err = errors.New("eof u32be")
		return 0
	}
	v := binary.BigEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v
}

func (c *byteCursor) u64le() uint64 {
	if c.off+8 > len(c.b) {
		c.err = errors.New("eof u64")
		return 0
	}
	v := binary.LittleEndian.Uint64(c.b[c.off:])
	c.off += 8
	return v
}

func (c *byteCursor) take(n int) []byte {
	if c.off+n > len(c.b) || n < 0 {
		c.err = errors.New("eof take")
		return nil
	}
	v := c.b[c.off : c.off+n]
	c.off += n
	return v
}

func popcount(v uint64) int { return bits.OnesCount64(v) }

func hexDump(data []byte, base int) string {
	var sb strings.Builder
	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		sb.WriteString(fmt.Sprintf("  %08x  ", base+i))
		for j := i; j < i+16; j++ {
			if j < end {
				sb.WriteString(fmt.Sprintf("%02x ", data[j]))
			} else {
				sb.WriteString("   ")
			}
			if j == i+7 {
				sb.WriteString(" ")
			}
		}
		sb.WriteString(" |")
		for j := i; j < end; j++ {
			c := data[j]
			if c >= 32 && c < 127 {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	return sb.String()
}

func macStr(b []byte) string {
	if len(b) < 6 {
		return "??:??:??:??:??:??"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func revMac(b []byte) string {
	if len(b) < 6 {
		return "??"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[5], b[4], b[3], b[2], b[1], b[0])
}

func isLocallyAdministered(b []byte) bool {
	if len(b) < 1 {
		return false
	}
	return b[0]&0x02 != 0
}

func isMulticast(b []byte) bool {
	if len(b) < 1 {
		return false
	}
	return b[0]&0x01 != 0
}

func md5hex(b []byte) string { h := md5.Sum(b); return hex.EncodeToString(h[:]) }

func sha1hex(b []byte) string { h := sha1.Sum(b); return hex.EncodeToString(h[:]) }

func sha256hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func hmacSHA1(key, msg []byte) []byte {
	m := hmac.New(sha1.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha1.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		var blk [4]byte
		binary.BigEndian.PutUint32(blk[:], uint32(block))
		u := hmacSHA1(password, append(append([]byte{}, salt...), blk[:]...))
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			u = hmacSHA1(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func aesCMAC(key, msg []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	bs := block.BlockSize()
	zero := make([]byte, bs)
	l := make([]byte, bs)
	block.Encrypt(l, zero)
	k1 := leftShiftXor(l)
	k2 := leftShiftXor(k1)

	var lastBlock []byte
	n := (len(msg) + bs - 1) / bs
	complete := false
	if n == 0 {
		n = 1
	} else {
		complete = len(msg)%bs == 0
	}
	if complete {
		lastBlock = xorBytes(msg[(n-1)*bs:], k1)
	} else {
		rem := msg[(n-1)*bs:]
		padded := make([]byte, bs)
		copy(padded, rem)
		padded[len(rem)] = 0x80
		lastBlock = xorBytes(padded, k2)
	}
	x := make([]byte, bs)
	for i := 0; i < n-1; i++ {
		y := xorBytes(x, msg[i*bs:(i+1)*bs])
		block.Encrypt(x, y)
	}
	y := xorBytes(x, lastBlock)
	out := make([]byte, bs)
	block.Encrypt(out, y)
	return out
}

func leftShiftXor(b []byte) []byte {
	out := make([]byte, len(b))
	carry := byte(0)
	for i := len(b) - 1; i >= 0; i-- {
		out[i] = (b[i] << 1) | carry
		carry = (b[i] >> 7) & 1
	}
	if b[0]&0x80 != 0 {
		out[len(out)-1] ^= 0x87
	}
	return out
}

func xorBytes(a, b []byte) []byte {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func aesCTRDecrypt(key, iv, ct []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	out := make([]byte, len(ct))
	s := cipher.NewCTR(block, iv)
	s.XORKeyStream(out, ct)
	return out
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func b64decode(s string) []byte {
	d, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return d
}

func crc8(b []byte) byte {
	var crc byte
	for _, x := range b {
		crc ^= x
		for i := 0; i < 8; i++ {
			if crc&0x80 != 0 {
				crc = (crc << 1) ^ 0x07
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func crc16CCITT(b []byte) uint16 {
	crc := uint16(0x1D0F)
	for _, x := range b {
		crc ^= uint16(x) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func crc32IEEE(b []byte) uint32 {
	crc := ^uint32(0)
	for _, x := range b {
		crc ^= uint32(x)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xEDB88320
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

type CapFrame struct {
	Index    int
	TsSec    uint32
	TsUsec   uint32
	Data     []byte
	OrigLen  uint32
	LinkType uint32
}

const (
	LinkEthernet   = 1
	LinkRaw        = 101
	Link80211      = 105
	Link80211Radio = 127 // radiotap
	LinkPPI        = 192
	LinkBLE        = 251
	Link802154     = 195
)

func loadBytes(path string) ([]byte, error) {
	return os.ReadFile(strings.TrimSpace(path))
}

func looksHex(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		case c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == ':' || c == ',':
		case c == 'x' || c == 'X':
		default:
			return false
		}
		n++
		if n > 4096 {
			break
		}
	}
	return true
}

func parseHexDump(b []byte) []byte {
	s := string(b)
	s = strings.ReplaceAll(s, "0x", "")
	s = strings.ReplaceAll(s, "0X", "")
	var sb strings.Builder
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			sb.WriteRune(c)
		}
	}
	h := sb.String()
	if len(h)%2 == 1 {
		h = h[:len(h)-1]
	}
	out, _ := hex.DecodeString(h)
	return out
}

func parsePcap(b []byte) ([]CapFrame, uint32, error) {
	if len(b) < 24 {
		return nil, 0, errors.New("pcap: too short")
	}
	magic := binary.BigEndian.Uint32(b[0:4])
	var bo binary.ByteOrder
	switch magic {
	case 0xa1b2c3d4, 0xa1b2cd34:
		bo = binary.BigEndian
	case 0xd4c3b2a1, 0x34cdb2a1:
		bo = binary.LittleEndian
	default:
		return nil, 0, errors.New("pcap: bad magic")
	}
	linkType := bo.Uint32(b[20:24])
	var frames []CapFrame
	off := 24
	idx := 0
	for off+16 <= len(b) {
		tsSec := bo.Uint32(b[off : off+4])
		tsUsec := bo.Uint32(b[off+4 : off+8])
		inclLen := bo.Uint32(b[off+8 : off+12])
		origLen := bo.Uint32(b[off+12 : off+16])
		off += 16
		if off+int(inclLen) > len(b) || inclLen > 1<<24 {
			break
		}
		data := make([]byte, inclLen)
		copy(data, b[off:off+int(inclLen)])
		off += int(inclLen)
		frames = append(frames, CapFrame{Index: idx, TsSec: tsSec, TsUsec: tsUsec, Data: data, OrigLen: origLen, LinkType: linkType})
		idx++
	}
	return frames, linkType, nil
}

func parsePcapNG(b []byte) ([]CapFrame, uint32, error) {
	if len(b) < 12 || binary.LittleEndian.Uint32(b[0:4]) != 0x0A0D0D0A {
		return nil, 0, errors.New("pcapng: not a section header")
	}
	bo := binary.ByteOrder(binary.LittleEndian)
	if binary.LittleEndian.Uint32(b[8:12]) != 0x1A2B3C4D {
		if binary.BigEndian.Uint32(b[8:12]) == 0x1A2B3C4D {
			bo = binary.BigEndian
		}
	}
	var frames []CapFrame
	var linkType uint32
	off := 0
	idx := 0
	for off+12 <= len(b) {
		bt := bo.Uint32(b[off : off+4])
		blen := bo.Uint32(b[off+4 : off+8])
		if blen < 12 || off+int(blen) > len(b) {
			break
		}
		body := b[off+8 : off+int(blen)-4]
		switch bt {
		case 0x00000001: // IDB
			if len(body) >= 2 {
				linkType = uint32(bo.Uint16(body[0:2]))
			}
		case 0x00000006: // EPB
			if len(body) >= 20 {
				capLen := bo.Uint32(body[12:16])
				if 20+int(capLen) <= len(body) {
					d := make([]byte, capLen)
					copy(d, body[20:20+int(capLen)])
					frames = append(frames, CapFrame{Index: idx, Data: d, OrigLen: capLen, LinkType: linkType})
					idx++
				}
			}
		case 0x00000003: // SPB
			if len(body) >= 4 {
				d := make([]byte, len(body)-4)
				copy(d, body[4:])
				frames = append(frames, CapFrame{Index: idx, Data: d, OrigLen: uint32(len(d)), LinkType: linkType})
				idx++
			}
		}
		off += int(blen)
	}
	return frames, linkType, nil
}

func loadCapture(path string) ([]CapFrame, uint32, error) {
	b, err := loadBytes(path)
	if err != nil {
		return nil, 0, err
	}
	return decodeCapture(b)
}

func decodeCapture(b []byte) ([]CapFrame, uint32, error) {
	if len(b) >= 4 {
		m := binary.BigEndian.Uint32(b[0:4])
		if m == 0xa1b2c3d4 || m == 0xd4c3b2a1 || m == 0xa1b2cd34 || m == 0x34cdb2a1 {
			return parsePcap(b)
		}
		if binary.LittleEndian.Uint32(b[0:4]) == 0x0A0D0D0A {
			return parsePcapNG(b)
		}
	}
	if looksHex(b) {
		raw := parseHexDump(b)
		if len(raw) > 0 {
			return []CapFrame{{Index: 0, Data: raw, OrigLen: uint32(len(raw)), LinkType: Link80211}}, Link80211, nil
		}
	}
	return []CapFrame{{Index: 0, Data: b, OrigLen: uint32(len(b)), LinkType: LinkRaw}}, LinkRaw, nil
}

func stripRadiotap(f CapFrame) []byte {
	if f.LinkType != Link80211Radio {
		return f.Data
	}
	if len(f.Data) < 4 {
		return f.Data
	}
	l := int(binary.LittleEndian.Uint16(f.Data[2:4]))
	if l <= 0 || l > len(f.Data) {
		return f.Data
	}
	return f.Data[l:]
}

func sortFindings(fs []engFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank(fs[i].Sev) != sevRank(fs[j].Sev) {
			return sevRank(fs[i].Sev) > sevRank(fs[j].Sev)
		}
		return fs[i].ID < fs[j].ID
	})
}

func wrapText(s string, width int) []string {
	words := strings.Fields(s)
	var lines []string
	var cur string
	for _, w := range words {
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	if len(lines) == 0 {
		lines = []string{""}
	}
	return lines
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func statMean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

func statVariance(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	m := statMean(xs)
	s := 0.0
	for _, x := range xs {
		d := x - m
		s += d * d
	}
	return s / float64(len(xs)-1)
}

func statStdDev(xs []float64) float64 { return math.Sqrt(statVariance(xs)) }

func statMin(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, x := range xs {
		if x < m {
			m = x
		}
	}
	return m
}

func statMax(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, x := range xs {
		if x > m {
			m = x
		}
	}
	return m
}

func statMedian(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64{}, xs...)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func statPercentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64{}, xs...)
	sort.Float64s(cp)
	if p <= 0 {
		return cp[0]
	}
	if p >= 100 {
		return cp[len(cp)-1]
	}
	rank := (p / 100) * float64(len(cp)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return cp[lo]
	}
	frac := rank - float64(lo)
	return cp[lo]*(1-frac) + cp[hi]*frac
}

func statZScores(xs []float64) []float64 {
	m := statMean(xs)
	sd := statStdDev(xs)
	out := make([]float64, len(xs))
	if sd == 0 {
		return out
	}
	for i, x := range xs {
		out[i] = (x - m) / sd
	}
	return out
}

func movingAverage(xs []float64, win int) []float64 {
	if win < 1 {
		win = 1
	}
	out := make([]float64, len(xs))
	for i := range xs {
		lo := i - win + 1
		if lo < 0 {
			lo = 0
		}
		s := 0.0
		for j := lo; j <= i; j++ {
			s += xs[j]
		}
		out[i] = s / float64(i-lo+1)
	}
	return out
}

func histogram(xs []float64, n int) ([]float64, []int) {
	if n < 1 {
		n = 1
	}
	lo, hi := statMin(xs), statMax(xs)
	edges := make([]float64, n+1)
	counts := make([]int, n)
	if hi == lo {
		hi = lo + 1
	}
	w := (hi - lo) / float64(n)
	for i := 0; i <= n; i++ {
		edges[i] = lo + float64(i)*w
	}
	for _, x := range xs {
		idx := int((x - lo) / w)
		if idx >= n {
			idx = n - 1
		}
		if idx < 0 {
			idx = 0
		}
		counts[idx]++
	}
	return edges, counts
}

func dbmToMilliwatt(dbm float64) float64 { return math.Pow(10, dbm/10) }

func milliwattToDbm(mw float64) float64 {
	if mw <= 0 {
		return -200
	}
	return 10 * math.Log10(mw)
}

func rssiQuality(dbm float64) int {
	switch {
	case dbm >= -50:
		return 100
	case dbm <= -100:
		return 0
	default:
		return int(2 * (dbm + 100))
	}
}

func rssiBars(dbm float64) string {
	q := rssiQuality(dbm)
	n := q / 20
	if n > 5 {
		n = 5
	}
	return strings.Repeat("|", n) + strings.Repeat(".", 5-n)
}

func freqToChan(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz >= 2412 && mhz <= 2472:
		return (mhz-2412)/5 + 1
	case mhz >= 5160 && mhz <= 5885:
		return (mhz - 5000) / 5
	case mhz >= 5955 && mhz <= 7115: // 6 GHz
		return (mhz - 5950) / 5
	}
	return 0
}

func chanToFreq24(ch int) int {
	if ch == 14 {
		return 2484
	}
	if ch >= 1 && ch <= 13 {
		return 2407 + ch*5
	}
	return 0
}

func snrGrade(snr float64) string {
	switch {
	case snr >= 40:
		return "A+"
	case snr >= 25:
		return "A"
	case snr >= 20:
		return "B"
	case snr >= 15:
		return "C"
	case snr >= 10:
		return "D"
	default:
		return "F"
	}
}

type TLV struct {
	Type   int
	Length int
	Value  []byte
	Offset int
}

func walkTLV(b []byte) []TLV {
	var out []TLV
	i := 0
	for i+2 <= len(b) {
		t := int(b[i])
		l := int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		out = append(out, TLV{Type: t, Length: l, Value: b[i+2 : i+2+l], Offset: i})
		i += 2 + l
	}
	return out
}

func walkTLV16(b []byte) []TLV {
	var out []TLV
	i := 0
	for i+3 <= len(b) {
		t := int(b[i])
		l := int(binary.LittleEndian.Uint16(b[i+1:]))
		if i+3+l > len(b) {
			break
		}
		out = append(out, TLV{Type: t, Length: l, Value: b[i+3 : i+3+l], Offset: i})
		i += 3 + l
	}
	return out
}

type GeoPoint struct {
	Name string
	Lat  float64
	Lon  float64
	Desc string
}

func xmlEsc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

func haversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	const Rk = 6371.0
	toRad := func(d float64) float64 { return d * math.Pi / 180 }
	dLat := toRad(lat2 - lat1)
	dLon := toRad(lon2 - lon1)
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(toRad(lat1))*math.Cos(toRad(lat2))*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return Rk * c
}

func aesCCMEncrypt(key, nonce, plaintext, aad []byte, micLen int) ([]byte, []byte) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil
	}
	bs := 16
	// CBC-MAC with B0
	L := 15 - len(nonce)
	if L < 2 {
		L = 2
	}
	b0 := make([]byte, bs)
	flags := byte(0)
	if len(aad) > 0 {
		flags |= 0x40
	}
	flags |= byte(((micLen - 2) / 2) << 3)
	flags |= byte(L - 1)
	b0[0] = flags
	copy(b0[1:], nonce)
	putLen(b0[bs-L:], len(plaintext))
	x := make([]byte, bs)
	cbc := func(blk []byte) {
		y := xorBytes(x, blk)
		block.Encrypt(x, y)
	}
	cbc(b0)
	if len(aad) > 0 {
		var hdr []byte
		if len(aad) < 0xFF00 {
			hdr = make([]byte, 2)
			binary.BigEndian.PutUint16(hdr, uint16(len(aad)))
		} else {
			hdr = make([]byte, 6)
			hdr[0] = 0xFF
			hdr[1] = 0xFE
			binary.BigEndian.PutUint32(hdr[2:], uint32(len(aad)))
		}
		full := append(append([]byte{}, hdr...), aad...)
		for len(full)%bs != 0 {
			full = append(full, 0)
		}
		for i := 0; i < len(full); i += bs {
			cbc(full[i : i+bs])
		}
	}
	pt := append([]byte{}, plaintext...)
	for len(pt)%bs != 0 {
		pt = append(pt, 0)
	}
	for i := 0; i < len(pt); i += bs {
		cbc(pt[i : i+bs])
	}
	mic := append([]byte{}, x[:micLen]...)
	// CTR encryption
	ctr := make([]byte, bs)
	ctr[0] = byte(L - 1)
	copy(ctr[1:], nonce)
	s := cipher.NewCTR(block, ctr) // S0 used for MIC then stream
	_ = s
	// Build keystream manually (S0 for MIC, S1.. for data)
	ct := make([]byte, len(plaintext))
	a := make([]byte, bs)
	a[0] = byte(L - 1)
	copy(a[1:], nonce)
	sb := make([]byte, bs)
	// S0 for MIC
	block.Encrypt(sb, a)
	for i := range mic {
		mic[i] ^= sb[i]
	}
	ctrVal := 1
	for i := 0; i < len(plaintext); i += bs {
		putLen(a[bs-L:], ctrVal)
		block.Encrypt(sb, a)
		for j := 0; j < bs && i+j < len(plaintext); j++ {
			ct[i+j] = plaintext[i+j] ^ sb[j]
		}
		ctrVal++
	}
	return ct, mic
}

func putLen(dst []byte, v int) {
	for i := len(dst) - 1; i >= 0; i-- {
		dst[i] = byte(v & 0xFF)
		v >>= 8
	}
}

func sha512hex(b []byte) string {
	h := sha512.Sum512(b)
	return hex.EncodeToString(h[:])
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

type Dot11 struct {
	Version   int
	Type      int
	Subtype   int
	ToDS      bool
	FromDS    bool
	MoreFrag  bool
	Retry     bool
	PwrMgmt   bool
	MoreData  bool
	Protected bool
	Order     bool
	Duration  uint16
	Addr1     []byte // RA / DA
	Addr2     []byte // TA / SA
	Addr3     []byte // BSSID
	Seq       uint16
	Frag      int
	Body      []byte
	OK        bool
}

var dot11TypeName = map[int]string{0: "Management", 1: "Control", 2: "Data", 3: "Extension"}

var dot11MgmtSubtype = map[int]string{
	0:  "Association Request",
	1:  "Association Response",
	2:  "Reassociation Request",
	3:  "Reassociation Response",
	4:  "Probe Request",
	5:  "Probe Response",
	6:  "Timing Advertisement",
	8:  "Beacon",
	9:  "ATIM",
	10: "Disassociation",
	11: "Authentication",
	12: "Deauthentication",
	13: "Action",
	14: "Action No Ack",
}

var dot11CtrlSubtype = map[int]string{
	2:  "Trigger",
	4:  "Beamforming engReport Poll",
	5:  "VHT/HE NDP Announcement",
	6:  "Control Frame Extension",
	7:  "Control Wrapper",
	8:  "Block Ack Request",
	9:  "Block Ack",
	10: "PS-Poll",
	11: "RTS",
	12: "CTS",
	13: "ACK",
	14: "CF-End",
	15: "CF-End + CF-Ack",
}

var dot11DataSubtype = map[int]string{
	0:  "Data",
	1:  "Data + CF-Ack",
	2:  "Data + CF-Poll",
	4:  "Null (no data)",
	8:  "QoS Data",
	9:  "QoS Data + CF-Ack",
	10: "QoS Data + CF-Poll",
	12: "QoS Null",
}

func dot11SubtypeName(typ, sub int) string {
	switch typ {
	case 0:
		if n, ok := dot11MgmtSubtype[sub]; ok {
			return n
		}
	case 1:
		if n, ok := dot11CtrlSubtype[sub]; ok {
			return n
		}
	case 2:
		if n, ok := dot11DataSubtype[sub]; ok {
			return n
		}
	}
	return fmt.Sprintf("Subtype-%d", sub)
}

var dot11ReasonCode = map[int]string{
	0:  "Reserved",
	1:  "Unspecified",
	2:  "Previous auth no longer valid",
	3:  "Deauth: leaving/left",
	4:  "Disassoc: inactivity",
	5:  "Disassoc: AP overloaded",
	6:  "Class-2 frame from nonauth STA",
	7:  "Class-3 frame from nonassoc STA",
	8:  "Disassoc: leaving BSS",
	9:  "STA not authenticated",
	10: "Power capability unacceptable",
	11: "Supported channels unacceptable",
	13: "Invalid information element",
	14: "MIC failure",
	15: "4-Way Handshake timeout",
	16: "Group Key Handshake timeout",
	17: "4-Way IE mismatch",
	18: "Invalid group cipher",
	19: "Invalid pairwise cipher",
	20: "Invalid AKMP",
	21: "Unsupported RSN version",
	22: "Invalid RSN capabilities",
	23: "802.1X auth failed",
	24: "Cipher suite rejected by policy",
	34: "Disassoc: low ACK / QoS",
}

var dot11StatusCode = map[int]string{
	0:  "Success",
	1:  "Unspecified failure",
	10: "Capabilities unsupported",
	11: "Reassoc denied (no assoc)",
	12: "Assoc denied (other reason)",
	13: "Auth algorithm unsupported",
	14: "Auth out of sequence",
	15: "Auth challenge failure",
	16: "Auth timeout",
	17: "AP out of capacity",
	18: "Unsupported basic rates",
	40: "Invalid information element",
	43: "Invalid pairwise cipher",
	44: "Invalid AKMP",
}

func parseDot11(b []byte) Dot11 {
	var d Dot11
	if len(b) < 10 {
		return d
	}
	fc := binary.LittleEndian.Uint16(b[0:2])
	d.Version = int(fc & 0x3)
	d.Type = int((fc >> 2) & 0x3)
	d.Subtype = int((fc >> 4) & 0xF)
	d.ToDS = fc&0x0100 != 0
	d.FromDS = fc&0x0200 != 0
	d.MoreFrag = fc&0x0400 != 0
	d.Retry = fc&0x0800 != 0
	d.PwrMgmt = fc&0x1000 != 0
	d.MoreData = fc&0x2000 != 0
	d.Protected = fc&0x4000 != 0
	d.Order = fc&0x8000 != 0
	d.Duration = binary.LittleEndian.Uint16(b[2:4])
	d.Addr1 = b[4:10]
	if len(b) >= 16 {
		d.Addr2 = b[10:16]
	}
	if len(b) >= 22 {
		d.Addr3 = b[16:22]
		sc := binary.LittleEndian.Uint16(b[22:24])
		d.Seq = sc >> 4
		d.Frag = int(sc & 0xF)
	}
	hdrLen := 24
	if d.Type == 0 && d.Subtype == 8 { // beacon has fixed params before IEs handled by caller
		if len(b) > hdrLen {
			d.Body = b[hdrLen:]
		}
	} else if len(b) > hdrLen {
		d.Body = b[hdrLen:]
	}
	d.OK = true
	return d
}

func rsnCipherName(sel uint32) string {
	switch sel & 0xFF {
	case 0:
		return "Use group"
	case 1:
		return "WEP-40"
	case 2:
		return "TKIP"
	case 4:
		return "CCMP-128"
	case 5:
		return "WEP-104"
	case 8:
		return "GCMP-128"
	case 9:
		return "GCMP-256"
	case 10:
		return "CCMP-256"
	}
	return fmt.Sprintf("cipher-%d", sel&0xFF)
}

func rsnAKMName(sel uint32) string {
	switch sel & 0xFF {
	case 1:
		return "802.1X"
	case 2:
		return "PSK"
	case 3:
		return "FT-802.1X"
	case 4:
		return "FT-PSK"
	case 5:
		return "802.1X-SHA256"
	case 6:
		return "PSK-SHA256"
	case 8:
		return "SAE (WPA3)"
	case 9:
		return "FT-SAE"
	case 11:
		return "802.1X-Suite-B"
	case 12:
		return "802.1X-Suite-B-192"
	case 18:
		return "OWE"
	}
	return fmt.Sprintf("akm-%d", sel&0xFF)
}

var ouiVendor = map[string]string{
	"00:03:7f": "Atheros",
	"00:0c:43": "Ralink",
	"00:13:10": "Cisco-Linksys",
	"00:14:bf": "Cisco-Linksys",
	"00:16:b6": "Cisco-Linksys",
	"00:18:4d": "Netgear",
	"00:1a:11": "Google",
	"00:1b:63": "Apple",
	"00:1d:0f": "TP-Link",
	"00:1e:58": "D-Link",
	"00:21:29": "Cisco-Linksys",
	"00:23:69": "Cisco-Linksys",
	"00:25:9c": "Cisco-Linksys",
	"00:26:bb": "Apple",
	"00:50:f2": "Microsoft",
	"00:90:4c": "Epigram",
	"08:00:27": "VirtualBox",
	"18:fe:34": "Espressif",
	"24:a4:3c": "Ubiquiti",
	"28:6c:07": "Xiaomi",
	"2c:f0:5d": "Micro-Star",
	"3c:5a:b4": "Google",
	"40:9f:38": "AzureWave",
	"44:65:0d": "Amazon",
	"50:c7:bf": "TP-Link",
	"5c:cf:7f": "Espressif",
	"68:ff:7b": "TP-Link",
	"74:da:38": "Edimax",
	"7c:df:a1": "Espressif",
	"84:16:f9": "TP-Link",
	"8c:85:90": "Apple",
	"90:9a:4a": "TP-Link",
	"ac:22:0b": "ASUSTek",
	"b0:4e:26": "TP-Link",
	"b8:27:eb": "Raspberry Pi",
	"c8:3a:35": "Tenda",
	"d8:3a:dd": "Raspberry Pi",
	"dc:a6:32": "Raspberry Pi",
	"e4:5f:01": "Raspberry Pi",
	"f0:9f:c2": "Ubiquiti",
	"fc:ec:da": "Ubiquiti",
}

func ouiLookup(mac string) string {
	if len(mac) < 8 {
		return "Unknown"
	}
	p := strings.ToLower(mac[:8])
	if v, ok := ouiVendor[p]; ok {
		return v
	}
	return "Unknown"
}

type wifiChannel struct {
	Num   int
	FreqM int
	Band  string
	Width int
	DFS   bool
	PSC   bool // 6 GHz preferred scanning channel
}

func build24() []wifiChannel {
	var ch []wifiChannel
	for n := 1; n <= 13; n++ {
		ch = append(ch, wifiChannel{Num: n, FreqM: 2407 + n*5, Band: "2.4GHz", Width: 20})
	}
	ch = append(ch, wifiChannel{Num: 14, FreqM: 2484, Band: "2.4GHz", Width: 20})
	return ch
}

func build5() []wifiChannel {
	// UNII-1,2,2e,3 20MHz channels with DFS flags.
	nums := []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
	dfs := map[int]bool{52: true, 56: true, 60: true, 64: true, 100: true, 104: true, 108: true, 112: true, 116: true, 120: true, 124: true, 128: true, 132: true, 136: true, 140: true, 144: true}
	var ch []wifiChannel
	for _, n := range nums {
		ch = append(ch, wifiChannel{Num: n, FreqM: 5000 + n*5, Band: "5GHz", Width: 20, DFS: dfs[n]})
	}
	return ch
}

func build6() []wifiChannel {
	// 6 GHz 20MHz channels 1..233 step 4; PSC every 16 channels (5,21,37,...).
	psc := map[int]bool{}
	for p := 5; p <= 233; p += 16 {
		psc[p] = true
	}
	var ch []wifiChannel
	for n := 1; n <= 233; n += 4 {
		ch = append(ch, wifiChannel{Num: n, FreqM: 5950 + n*5, Band: "6GHz", Width: 20, PSC: psc[n]})
	}
	return ch
}

type regDomain struct {
	Code    string
	Name    string
	Ch24Max int
	Allow5  bool
	Allow6  bool
	Note    string
}

var regDomains = []regDomain{
	{"US", "FCC (United States)", 11, true, true, "ch 12-14 disallowed in 2.4; 6 GHz LPI/VLP"},
	{"EU", "ETSI (Europe)", 13, true, true, "ch 14 disallowed; DFS/TPC required on many 5 GHz"},
	{"JP", "Japan (MIC)", 14, true, false, "ch 14 DSSS-only; 6 GHz limited"},
	{"CN", "China (SRRC)", 13, true, false, "5 GHz subset; 6 GHz not authorized"},
	{"AU", "Australia (ACMA)", 13, true, true, "similar to ETSI"},
	{"KR", "Korea (KCC)", 13, true, true, "6 GHz authorized"},
	{"BR", "Brazil (ANATEL)", 13, true, true, ""},
	{"IN", "India (WPC)", 13, true, true, "5 GHz subset; 6 GHz under review"},
	{"WW", "World/Generic", 13, true, false, "conservative default"},
}

var nonOverlap24 = [][]int{{1, 6, 11}, {1, 5, 9, 13}, {1, 7, 13}}

type apObs struct {
	BSSID   string
	SSID    string
	Channel int
	RSSI    int
	Band    string
	Width   int
}

func loadAPObs(src string, demo bool) ([]apObs, error) {
	if demo {
		return demoAPObs(), nil
	}
	b, err := loadBytes(src)
	if err != nil {
		return nil, err
	}
	var out []apObs
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		low := strings.ToLower(ln)
		if strings.HasPrefix(low, "bssid") || strings.HasPrefix(low, "ssid") {
			continue
		}
		cols := strings.Split(ln, ",")
		if len(cols) < 3 {
			continue
		}
		o := apObs{BSSID: strings.TrimSpace(cols[0]), SSID: strings.TrimSpace(cols[1])}
		o.Channel, _ = strconv.Atoi(strings.TrimSpace(cols[2]))
		if len(cols) >= 4 {
			o.RSSI, _ = strconv.Atoi(strings.TrimSpace(cols[3]))
		}
		o.Band = chanBandOf(o.Channel)
		o.Width = 20
		if len(cols) >= 5 {
			o.Width, _ = strconv.Atoi(strings.TrimSpace(cols[4]))
		}
		out = append(out, o)
	}
	return out, nil
}

func chanBandOf(ch int) string {
	switch {
	case ch >= 1 && ch <= 14:
		return "2.4GHz"
	case ch >= 36 && ch <= 177:
		return "5GHz"
	default:
		return "6GHz"
	}
}

func demoAPObs() []apObs {
	return []apObs{
		{"00:11:22:aa:bb:01", "HomeNet", 6, -45, "2.4GHz", 20},
		{"00:11:22:aa:bb:02", "Neighbor1", 6, -60, "2.4GHz", 20},
		{"00:11:22:aa:bb:03", "Neighbor2", 6, -66, "2.4GHz", 20},
		{"00:11:22:aa:bb:04", "Cafe", 3, -58, "2.4GHz", 40},
		{"00:11:22:aa:bb:05", "Office2G", 11, -70, "2.4GHz", 20},
		{"00:11:22:aa:bb:06", "Office5G", 36, -52, "5GHz", 80},
		{"00:11:22:aa:bb:07", "GuestAP", 52, -63, "5GHz", 20},
		{"00:11:22:aa:bb:08", "Warehouse", 149, -58, "5GHz", 40},
		{"00:11:22:aa:bb:09", "Next6E", 37, -55, "6GHz", 80},
	}
}

func overlap24(a, b int) bool {
	if a < 1 || a > 14 || b < 1 || b > 14 {
		return false
	}
	d := a - b
	if d < 0 {
		d = -d
	}
	return d < 5
}

func interferenceScore(obs []apObs, ch int) float64 {
	var score float64
	for _, o := range obs {
		w := float64(rssiQuality(float64(o.RSSI))) / 100
		if o.Channel == ch {
			score += 2 * w
		} else if chanBandOf(ch) == "2.4GHz" && overlap24(ch, o.Channel) {
			score += 1 * w
		}
	}
	return score
}

func analyze(src string, demo bool) *engReport {
	r := engNewReport(src)
	if demo {
		r.Source = "[synthetic site-survey CSV]"
	}
	obs, err := loadAPObs(src, demo)
	if err != nil {
		r.note("load error: " + err.Error())
		r.grade()
		return r
	}
	r.stat("APs observed", strconv.Itoa(len(obs)))
	bandCount := map[string]int{}
	chanCount := map[int]int{}
	for _, o := range obs {
		bandCount[o.Band]++
		chanCount[o.Channel]++
	}
	for b, n := range bandCount {
		r.stat("APs on "+b, strconv.Itoa(n))
	}

	// channel utilization table (2.4)
	ut := Table{Title: "2.4 GHz Channel Utilization", Headers: []string{"Ch", "Freq", "APs here", "Interference", "Rating"}}
	for n := 1; n <= 14; n++ {
		sc := interferenceScore(obs, n)
		ut.Rows = append(ut.Rows, []string{
			strconv.Itoa(n), strconv.Itoa(chanToFreq24(n)) + "MHz",
			strconv.Itoa(chanCount[n]), fmt.Sprintf("%.1f", sc), ratingOf(sc),
		})
	}
	r.addTable(ut)

	// recommend best 2.4 channel from {1,6,11}
	best := 1
	bestScore := math.MaxFloat64
	for _, c := range []int{1, 6, 11} {
		s := interferenceScore(obs, c)
		if s < bestScore {
			bestScore = s
			best = c
		}
	}
	r.stat("Recommended 2.4 channel", fmt.Sprintf("%d (score %.1f)", best, bestScore))

	// 5GHz observed table
	ft := Table{Title: "5/6 GHz Observations", Headers: []string{"BSSID", "SSID", "Ch", "Band", "Width", "RSSI", "DFS"}}
	all5 := build5()
	dfsSet := map[int]bool{}
	for _, c := range all5 {
		dfsSet[c.Num] = c.DFS
	}
	for _, o := range obs {
		if o.Band == "2.4GHz" {
			continue
		}
		ft.Rows = append(ft.Rows, []string{o.BSSID, o.SSID, strconv.Itoa(o.Channel), o.Band, strconv.Itoa(o.Width), strconv.Itoa(o.RSSI), yn(dfsSet[o.Channel])})
	}
	r.addTable(ft)

	// dwell plan for a scanning hopper
	dp := Table{Title: "Scan Dwell Plan", Headers: []string{"Channel", "Band", "Dwell(ms)", "Note"}}
	plan := buildDwellPlan(obs)
	for _, p := range plan {
		dp.Rows = append(dp.Rows, p)
	}
	r.addTable(dp)

	chanhopFindings(r, obs, best, bestScore)
	r.grade()
	return r
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func ratingOf(score float64) string {
	switch {
	case score == 0:
		return "clear"
	case score < 1:
		return "light"
	case score < 3:
		return "busy"
	default:
		return "congested"
	}
}

func buildDwellPlan(obs []apObs) [][]string {
	// Active channels get longer dwell; DFS channels need passive longer dwell.
	active := map[int]bool{}
	for _, o := range obs {
		active[o.Channel] = true
	}
	var plan [][]string
	for _, c := range []int{1, 6, 11} {
		d := "110"
		note := "primary 2.4 non-overlap"
		if active[c] {
			d = "250"
			note = "active — longer dwell"
		}
		plan = append(plan, []string{strconv.Itoa(c), "2.4GHz", d, note})
	}
	for _, c := range build5() {
		if !active[c.Num] && !c.DFS {
			continue
		}
		d := "120"
		note := "UNII"
		if c.DFS {
			d = "500"
			note = "DFS — passive scan, long dwell"
		}
		if active[c.Num] {
			note += " (active)"
		}
		plan = append(plan, []string{strconv.Itoa(c.Num), "5GHz", d, note})
	}
	for _, c := range build6() {
		if c.PSC {
			plan = append(plan, []string{strconv.Itoa(c.Num), "6GHz", "120", "PSC preferred scan channel"})
		}
	}
	return plan
}

func chanhopFindings(r *engReport, obs []apObs, best int, bestScore float64) {
	// co-channel congestion
	for _, c := range []int{1, 6, 11} {
		cnt := 0
		for _, o := range obs {
			if o.Channel == c {
				cnt++
			}
		}
		if cnt >= 3 {
			r.add(engFinding{Title: fmt.Sprintf("Congestion on 2.4 GHz ch %d", c), Sev: SevMedium,
				Desc:  fmt.Sprintf("%d APs share channel %d — co-channel contention reduces airtime for all.", cnt, c),
				Mitre: []string{"T1040"}, Rec: fmt.Sprintf("Rebalance to the least-used non-overlapping channel (recommended: %d).", best)})
		}
	}
	// 40MHz in 2.4
	for _, o := range obs {
		if o.Band == "2.4GHz" && o.Width >= 40 {
			r.add(engFinding{Title: "40 MHz in 2.4 GHz", Sev: SevLow,
				Desc: fmt.Sprintf("AP %s (%s) uses %dMHz in 2.4 GHz, which overlaps most of the band and harms neighbours.", o.SSID, o.BSSID, o.Width),
				Loc:  o.BSSID, Mitre: []string{"T1040"}, Rec: "Use 20 MHz in 2.4 GHz; reserve wide channels for 5/6 GHz."})
			break
		}
	}
	// DFS usage note
	dfsSet := map[int]bool{}
	for _, c := range build5() {
		dfsSet[c.Num] = c.DFS
	}
	for _, o := range obs {
		if dfsSet[o.Channel] {
			r.add(engFinding{Title: "DFS channel in use", Sev: SevInfo,
				Desc: fmt.Sprintf("AP %s uses DFS channel %d; radar detection can force a channel change (service blip).", o.SSID, o.Channel),
				Loc:  o.BSSID, Mitre: []string{"T1040"}, Rec: "Acceptable, but keep a non-DFS fallback for latency-sensitive use."})
			break
		}
	}
	r.add(engFinding{Title: "Channel plan computed", Sev: SevInfo,
		Desc:  fmt.Sprintf("Recommended 2.4 GHz channel %d (interference score %.1f). See dwell plan for scanner timing.", best, bestScore),
		Mitre: []string{"T1040"}})
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
