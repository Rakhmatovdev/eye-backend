package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type report struct {
	Users              int       `json:"virtual_users"`
	DurationSeconds    float64   `json:"duration_seconds"`
	Requests           int       `json:"requests"`
	LatencySamples     int       `json:"latency_samples"`
	SamplesTruncated   bool      `json:"samples_truncated"`
	RequestsPerSecond  float64   `json:"requests_per_second"`
	P95MS              float64   `json:"p95_ms"`
	Errors             int       `json:"errors"`
	ErrorPercent       float64   `json:"error_percent"`
	TargetP95MS        float64   `json:"target_p95_ms"`
	TargetErrorPercent float64   `json:"target_error_percent"`
	Passed             bool      `json:"passed"`
	Paths              []string  `json:"paths"`
	At                 time.Time `json:"at"`
}

func main() {
	base := flag.String("url", "http://localhost:8080", "isolated test API origin")
	users := flag.Int("users", 100, "concurrent virtual users")
	duration := flag.Duration("duration", 30*time.Second, "test duration")
	p95 := flag.Float64("p95-ms", 750, "maximum p95 latency")
	errorPercent := flag.Float64("error-percent", 1, "maximum error percentage")
	paths := flag.String("paths", "/api/v1/entities?page=1&limit=50,/api/v1/cases/page?page=1&limit=20", "comma-separated read routes")
	output := flag.String("output", "", "report path")
	origin := flag.String("origin", "http://localhost:3001", "allowed application origin")
	remote := flag.Bool("allow-remote", false, "allow an explicitly supplied remote test host")
	flag.Parse()
	if os.Getenv("KOZ_LOAD_TEST_ALLOW") != "isolated" {
		fmt.Fprintln(os.Stderr, "Set KOZ_LOAD_TEST_ALLOW=isolated only for an isolated test deployment")
		os.Exit(2)
	}
	target, err := url.Parse(*base)
	if err != nil || target.Scheme != "http" && target.Scheme != "https" || target.User != nil || target.RawQuery != "" || target.Fragment != "" {
		panic("invalid origin")
	}
	if !*remote && target.Hostname() != "localhost" && target.Hostname() != "127.0.0.1" {
		panic("remote host requires -allow-remote")
	}
	if *users < 1 || *users > 500 || *duration < time.Second || *duration > 10*time.Minute {
		panic("bounded users/duration required")
	}
	routes := strings.Split(*paths, ",")
	for _, p := range routes {
		if !strings.HasPrefix(p, "/api/v1/") || strings.Contains(p, "..") || strings.Contains(p, "://") {
			panic("only API read paths allowed")
		}
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConns: 500, MaxIdleConnsPerHost: 500, MaxConnsPerHost: 500}}
	email, password := os.Getenv("KOZ_LOAD_EMAIL"), os.Getenv("KOZ_LOAD_PASSWORD")
	if email == "" || password == "" {
		panic("set KOZ_LOAD_EMAIL and KOZ_LOAD_PASSWORD")
	}
	login, _ := json.Marshal(map[string]string{"email": email, "password": password})
	req, _ := http.NewRequest("POST", strings.TrimRight(*base, "/")+"/api/v1/auth/login", bytes.NewReader(login))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", *origin)
	response, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	var result struct {
		Data struct {
			User json.RawMessage `json:"user"`
		} `json:"data"`
	}
	err = json.NewDecoder(response.Body).Decode(&result)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || len(result.Data.User) == 0 {
		panic("load-test login failed or requires MFA")
	}
	var failures atomic.Int64
	var requests atomic.Int64
	var mu sync.Mutex
	latencies := []float64{}
	start := time.Now()
	deadline := start.Add(*duration)
	var wg sync.WaitGroup
	for u := 0; u < *users; u++ {
		wg.Add(1)
		go func(user int) {
			defer wg.Done()
			iteration := 0
			for time.Now().Before(deadline) {
				path := routes[(user+iteration)%len(routes)]
				iteration++
				request, _ := http.NewRequest("GET", strings.TrimRight(*base, "/")+path, nil)
				request.Header.Set("Origin", *origin)
				started := time.Now()
				r, e := client.Do(request)
				failed := e != nil
				if e == nil {
					_, readErr := io.Copy(io.Discard, io.LimitReader(r.Body, 4<<20))
					r.Body.Close()
					failed = readErr != nil || r.StatusCode < 200 || r.StatusCode >= 300
				}
				if failed {
					failures.Add(1)
				}
				elapsed := float64(time.Since(started).Microseconds()) / 1000
				requests.Add(1)
				mu.Lock()
				if len(latencies) < 100000 {
					latencies = append(latencies, elapsed)
				}
				mu.Unlock()
				time.Sleep(100 * time.Millisecond)
			}
		}(u)
	}
	wg.Wait()
	sort.Float64s(latencies)
	elapsed := time.Since(start).Seconds()
	out := report{Users: *users, DurationSeconds: elapsed, Requests: int(requests.Load()), LatencySamples: len(latencies), SamplesTruncated: int(requests.Load()) > len(latencies), Errors: int(failures.Load()), TargetP95MS: *p95, TargetErrorPercent: *errorPercent, Paths: routes, At: time.Now().UTC()}
	if len(latencies) > 0 {
		out.RequestsPerSecond = float64(out.Requests) / elapsed
		out.P95MS = latencies[(95*len(latencies)+99)/100-1]
		out.ErrorPercent = 100 * float64(out.Errors) / float64(out.Requests)
	}
	out.Passed = out.Requests > 0 && !out.SamplesTruncated && out.P95MS <= *p95 && out.ErrorPercent <= *errorPercent
	data, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(data))
	if *output != "" {
		if err = os.WriteFile(*output, data, 0600); err != nil {
			panic(err)
		}
	}
	if !out.Passed {
		os.Exit(1)
	}
}
