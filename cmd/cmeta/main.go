// cmeta — the Cyber Metadata command-line client.
//
// A thin, dependency-free client over the public HTTP API. It identifies itself
// with a `cmeta/<version>` User-Agent so the server excludes it from the
// research/measurement stores (CLI traffic must not pollute browser-derived
// datasets). It is still subject to the normal per-IP rate limit and backs off
// politely on HTTP 429.
//
//	cmeta ip <ip>          cleanliness verdict for an IP
//	cmeta me               your current exit IP, as the internet sees it
//	cmeta asn <number>     ASN summary: name, type, prefix counts, reputation
//	cmeta whois <domain>   de-identified WHOIS + domain age / NRD
//	cmeta version
//
// Flags: --api <base> --json -q/--quiet --timeout <dur> --no-color
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// version is overridable at build time: -ldflags "-X main.version=<v>".
var version = "0.1.3"

const defaultAPI = "https://api.ipok.dev"

type options struct {
	api     string
	jsonOut bool
	quiet   bool
	timeout time.Duration
	noColor bool
	lang    string // "zh" or "en" — sent as Accept-Language
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	opt := options{api: defaultAPI, timeout: 15 * time.Second, lang: defaultLang()}
	if v := os.Getenv("CMETA_API"); v != "" {
		opt.api = v
	}
	var pos []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--json":
			opt.jsonOut = true
		case a == "-q" || a == "--quiet":
			opt.quiet = true
		case a == "--no-color":
			opt.noColor = true
		case a == "-h" || a == "--help":
			usage()
			return 0
		case strings.HasPrefix(a, "--lang="):
			if !setLang(&opt, strings.TrimPrefix(a, "--lang=")) {
				return fail("invalid --lang (want zh or en)")
			}
		case a == "--lang":
			if i+1 >= len(argv) {
				return fail("flag %s needs a value", a)
			}
			i++
			if !setLang(&opt, argv[i]) {
				return fail("invalid --lang (want zh or en)")
			}
		case a == "--api" || a == "--timeout":
			if i+1 >= len(argv) {
				return fail("flag %s needs a value", a)
			}
			i++
			if a == "--api" {
				opt.api = argv[i]
			} else if d, err := time.ParseDuration(argv[i]); err == nil {
				opt.timeout = d
			} else {
				return fail("invalid --timeout %q", argv[i])
			}
		case strings.HasPrefix(a, "--api="):
			opt.api = strings.TrimPrefix(a, "--api=")
		case strings.HasPrefix(a, "--timeout="):
			d, err := time.ParseDuration(strings.TrimPrefix(a, "--timeout="))
			if err != nil {
				return fail("invalid --timeout")
			}
			opt.timeout = d
		case strings.HasPrefix(a, "-"):
			return fail("unknown flag %q (try --help)", a)
		default:
			pos = append(pos, a)
		}
	}
	if !isTTY() {
		opt.noColor = true
	}
	opt.api = strings.TrimRight(opt.api, "/")

	if len(pos) == 0 {
		usage()
		return 1
	}
	switch pos[0] {
	case "ip":
		if len(pos) < 2 {
			return fail("usage: cmeta ip <ip>")
		}
		return cmdProfile(opt, "/v1/ip/"+url.PathEscape(pos[1]))
	case "me":
		return cmdProfile(opt, "/v1/me")
	case "whois":
		if len(pos) < 2 {
			return fail("usage: cmeta whois <domain>")
		}
		return cmdWhois(opt, pos[1])
	case "asn":
		if len(pos) < 2 {
			return fail("usage: cmeta asn <number>")
		}
		return cmdAsn(opt, pos[1])
	case "version":
		fmt.Println("cmeta " + version)
		return 0
	case "help":
		usage()
		return 0
	default:
		return fail("unknown command %q (try --help)", pos[0])
	}
}

// ---- commands ---------------------------------------------------------------

type ipProfile struct {
	IP         string  `json:"ip"`
	Verdict    string  `json:"verdict"`
	CleanScore int     `json:"clean_score"`
	RiskScore  int     `json:"risk_score"`
	Confidence float64 `json:"confidence"`
	UsageType  string  `json:"usage_type"`
	RDNS       string  `json:"rdns"`
	ASN        struct {
		ASN         int    `json:"asn"`
		ASName      string `json:"as_name"`
		CountryCode string `json:"country_code"`
	} `json:"asn"`
	Geo struct {
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
	} `json:"geo"`
	Reasons []string `json:"reasons"`
}

func cmdProfile(opt options, path string) int {
	body, status, err := apiGet(opt, path)
	if err != nil {
		return fail("%v", err)
	}
	if status == http.StatusNotFound {
		return fail("not found")
	}
	if status != 200 {
		return failHTTP(body, status)
	}
	if opt.jsonOut {
		os.Stdout.Write(body)
		fmt.Println()
		return 0
	}
	var p ipProfile
	if err := json.Unmarshal(body, &p); err != nil {
		return fail("bad response: %v", err)
	}
	if opt.quiet {
		fmt.Printf("%s %d\n", p.Verdict, p.CleanScore)
		return 0
	}
	c := newColor(opt.noColor)
	fmt.Printf("%s  %s  clean %d / risk %d  conf %.2f\n",
		p.IP, c.verdict(p.Verdict), p.CleanScore, p.RiskScore, p.Confidence)
	loc := strings.TrimSpace(strings.Trim(p.Geo.City+" "+p.Geo.CountryCode, " "))
	asn := ""
	if p.ASN.ASN != 0 {
		asn = fmt.Sprintf("AS%d %s · ", p.ASN.ASN, p.ASN.ASName)
	}
	fmt.Printf("  %s%s · usage=%s", asn, dash(loc), dash(p.UsageType))
	if p.RDNS != "" {
		fmt.Printf(" · rdns %s", p.RDNS)
	}
	fmt.Println()
	for i, r := range p.Reasons {
		if i >= 3 {
			break
		}
		fmt.Printf("  • %s\n", r)
	}
	return 0
}

type whoisLookup struct {
	Domain            string   `json:"domain"`
	RegistrableDomain string   `json:"registrable_domain"`
	Found             bool     `json:"found"`
	CreateDate        string   `json:"create_date"`
	UpdateDate        string   `json:"update_date"`
	ExpireDate        string   `json:"expire_date"`
	AgeDays           *int     `json:"age_days"`
	NRDLevel          string   `json:"nrd_level"`
	NS                []string `json:"ns"`
	Registrar         string   `json:"registrar"`
	RegistrantCountry string   `json:"registrant_country"`
	DNSSEC            string   `json:"dnssec"`
	Source            string   `json:"source"`
}

func cmdWhois(opt options, domain string) int {
	body, status, err := apiGet(opt, "/v1/whois/"+url.PathEscape(domain))
	if err != nil {
		return fail("%v", err)
	}
	if status != 200 {
		return failHTTP(body, status)
	}
	if opt.jsonOut {
		os.Stdout.Write(body)
		fmt.Println()
		return 0
	}
	var w whoisLookup
	if err := json.Unmarshal(body, &w); err != nil {
		return fail("bad response: %v", err)
	}
	if !w.Found {
		if !opt.quiet {
			fmt.Printf("%s  not in corpus\n", w.Domain)
		}
		return 2
	}
	if opt.quiet {
		lvl := w.NRDLevel
		if lvl == "" {
			lvl = "ok"
		}
		fmt.Printf("%s %s\n", w.RegistrableDomain, lvl)
		return 0
	}
	c := newColor(opt.noColor)
	age := "?"
	if w.AgeDays != nil {
		age = fmt.Sprintf("%dd", *w.AgeDays)
	}
	tag := ""
	if w.NRDLevel != "" {
		tag = "  " + c.nrd(w.NRDLevel)
	}
	fmt.Printf("%s  age %s%s\n", w.RegistrableDomain, age, tag)
	fmt.Printf("  created %s · expires %s\n", dash(w.CreateDate), dash(w.ExpireDate))
	fmt.Printf("  registrar %s · country %s · dnssec %s\n",
		dash(w.Registrar), dash(w.RegistrantCountry), dash(w.DNSSEC))
	if len(w.NS) > 0 {
		fmt.Printf("  ns %s\n", strings.Join(w.NS, ", "))
	}
	return 0
}

type asnProfile struct {
	ASN            int     `json:"asn"`
	ASName         string  `json:"as_name"`
	CountryCode    string  `json:"country_code"`
	ISPType        string  `json:"isp_type"`
	ISPConfidence  float64 `json:"isp_confidence"`
	V4Prefixes     int     `json:"v4_prefixes"`
	V6Prefixes     int     `json:"v6_prefixes"`
	TotalPrefixes  int     `json:"total_prefixes"`
	IOCPrefixes    int     `json:"ioc_prefixes"`
	IOCDensity     float64 `json:"ioc_density"`
	ReputationTier string  `json:"reputation_tier"`
}

func cmdAsn(opt options, arg string) int {
	n := strings.TrimPrefix(strings.TrimPrefix(arg, "AS"), "as")
	if _, err := strconv.Atoi(n); err != nil {
		return fail("invalid ASN %q (e.g. cmeta asn 15169)", arg)
	}
	body, status, err := apiGet(opt, "/v1/asn/"+n)
	if err != nil {
		return fail("%v", err)
	}
	if status == http.StatusNotFound {
		return fail("ASN not found")
	}
	if status != 200 {
		return failHTTP(body, status)
	}
	if opt.jsonOut {
		os.Stdout.Write(body)
		fmt.Println()
		return 0
	}
	var a asnProfile
	if err := json.Unmarshal(body, &a); err != nil {
		return fail("bad response: %v", err)
	}
	if opt.quiet {
		fmt.Printf("AS%d %s %s\n", a.ASN, a.ISPType, a.ReputationTier)
		return 0
	}
	c := newColor(opt.noColor)
	fmt.Printf("%s  %s  %s\n", fmt.Sprintf("AS%d", a.ASN), dash(a.ASName), c.repTier(a.ReputationTier))
	fmt.Printf("  country %s · type %s (conf %.2f) · prefixes %d (v4 %d / v6 %d)\n",
		dash(a.CountryCode), dash(a.ISPType), a.ISPConfidence, a.TotalPrefixes, a.V4Prefixes, a.V6Prefixes)
	if a.IOCPrefixes > 0 {
		fmt.Printf("  IOC prefixes %d · density %.4f\n", a.IOCPrefixes, a.IOCDensity)
	}
	return 0
}

// ---- HTTP -------------------------------------------------------------------

// apiGet performs a GET with the cmeta User-Agent and a bounded 429 backoff.
func apiGet(opt options, path string) ([]byte, int, error) {
	client := &http.Client{Timeout: opt.timeout}
	url := opt.api + path
	const maxRetries = 4
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), opt.timeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return nil, 0, err
		}
		req.Header.Set("User-Agent", "cmeta/"+version)
		req.Header.Set("X-CM-Client", "cli")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", opt.lang)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return nil, 0, fmt.Errorf("request failed: %w", err)
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < maxRetries {
			wait := retryAfter(resp.Header.Get("Retry-After"))
			resp.Body.Close()
			cancel()
			fmt.Fprintf(os.Stderr, "rate limited, retrying in %s…\n", wait)
			time.Sleep(wait)
			continue
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		if err != nil {
			return nil, resp.StatusCode, fmt.Errorf("read failed: %w", err)
		}
		return b, resp.StatusCode, nil
	}
}

func retryAfter(h string) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && s > 0 {
		if s > 60 {
			s = 60
		}
		return time.Duration(s) * time.Second
	}
	return 2 * time.Second
}

// ---- output helpers ---------------------------------------------------------

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

type colorizer struct{ on bool }

func newColor(noColor bool) colorizer { return colorizer{on: !noColor} }

func (c colorizer) wrap(code, s string) string {
	if !c.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (c colorizer) verdict(v string) string {
	switch v {
	case "clean":
		return c.wrap("32", "verdict="+v) // green
	case "risky":
		return c.wrap("31", "verdict="+v) // red
	case "mixed":
		return c.wrap("33", "verdict="+v) // yellow
	default:
		return "verdict=" + v
	}
}

func (c colorizer) nrd(level string) string {
	if level == "high" {
		return c.wrap("31", "NRD:"+level)
	}
	return c.wrap("33", "NRD:"+level)
}

func (c colorizer) repTier(t string) string {
	switch t {
	case "high":
		return c.wrap("31", "rep="+t) // red
	case "elevated":
		return c.wrap("33", "rep="+t) // yellow
	case "clean":
		return c.wrap("32", "rep="+t) // green
	default:
		return "rep=" + t
	}
}

// defaultLang follows the shell locale: zh* -> zh, everything else en.
func defaultLang() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "zh") {
				return "zh"
			}
			return "en"
		}
	}
	return "en"
}

func setLang(opt *options, v string) bool {
	if v != "zh" && v != "en" {
		return false
	}
	opt.lang = v
	return true
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// failHTTP reports a non-200 response, surfacing the API's JSON `detail`
// message when it is a plain string (FastAPI validation errors ship a list —
// those keep the generic form).
func failHTTP(body []byte, status int) int {
	var e struct {
		Detail any `json:"detail"`
	}
	if err := json.Unmarshal(body, &e); err == nil {
		if s, ok := e.Detail.(string); ok && s != "" {
			return fail("HTTP %d: %s", status, s)
		}
	}
	return fail("server returned HTTP %d", status)
}

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "cmeta: "+format+"\n", a...)
	return 1
}

func usage() {
	fmt.Fprint(os.Stderr, `cmeta `+version+` — Cyber Metadata CLI

Usage:
  cmeta ip <ip>          cleanliness verdict for an IP
  cmeta me               your current exit IP, as the internet sees it
  cmeta asn <number>     ASN summary: name, type, prefix counts, reputation
  cmeta whois <domain>   de-identified WHOIS + domain age / NRD
  cmeta version

Flags:
  --api <base>     API base URL (default `+defaultAPI+`, or $CMETA_API)
  --lang <zh|en>   evidence language (default follows $LANG)
  --json           print the raw JSON response
  -q, --quiet      terse output for scripts
  --timeout <dur>  request timeout (default 15s)
  --no-color       disable ANSI colour
`)
}
