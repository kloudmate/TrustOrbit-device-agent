// Package region holds the built-in list of region hosts and the calls of the agent to its region.
package region

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// The origins of each region. The release sets them at link time. The agent never takes a host from
// a person, a file or the server.
var (
	usAPIOrigin string
	usAppOrigin string
)

type Region struct {
	Name string
	// APIOrigin receives each call of the agent.
	APIOrigin string
	// AppOrigin goes in the Origin header of each call, as the web app of the region sends it.
	AppOrigin string
}

// BuiltIn gives the regions of this build. A region without both origins is left out.
func BuiltIn() []Region {
	var regions []Region
	for _, r := range []Region{{Name: "us", APIOrigin: usAPIOrigin, AppOrigin: usAppOrigin}} {
		if r.APIOrigin != "" && r.AppOrigin != "" {
			regions = append(regions, r)
		}
	}
	return regions
}

var (
	tokenPattern        = regexp.MustCompile(`^([a-z]{2,16})\.[A-Za-z0-9_-]{43}$`)
	organizationPattern = regexp.MustCompile(`^org_[1-9A-HJ-NP-Za-km-z]{14}$`)
	devicePattern       = regexp.MustCompile(`^itm_[1-9A-HJ-NP-Za-km-z]{14}$`)
	checkPattern        = regexp.MustCompile(`^chk_[1-9A-HJ-NP-Za-km-z]{14}$`)
)

// OfToken finds the region that issued a device token, by the region name before its dot.
func OfToken(token string, regions []Region) (Region, bool) {
	m := tokenPattern.FindStringSubmatch(token)
	if m == nil {
		return Region{}, false
	}
	for _, r := range regions {
		if r.Name == m[1] {
			return r, true
		}
	}
	return Region{}, false
}

func ValidOrganizationID(id string) bool { return organizationPattern.MatchString(id) }

func ValidDeviceID(id string) bool { return devicePattern.MatchString(id) }

const (
	connectTimeout = 10 * time.Second
	tlsTimeout     = 10 * time.Second
	callTimeout    = 30 * time.Second
	// maxReportBytes is the body limit of the report route.
	maxReportBytes = 4096
	maxAnswerBytes = 16 << 10
	// MaxRetryAfter is the longest wait that the agent takes from a Retry-After.
	MaxRetryAfter = time.Hour
	// The region has five built-in device checks, each with a name of at most 32 characters. A list
	// past these bounds is not kept, so a hostile answer stays small in the store and on the channel.
	maxFailingChecks   = 8
	maxCheckNameLength = 32
)

type Client struct {
	http *http.Client
}

func NewClient() *Client {
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: connectTimeout}).DialContext,
		TLSHandshakeTimeout: tlsTimeout,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        1,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{http: &http.Client{
		Transport: transport,
		Timeout:   callTimeout,
		// A redirect could lead the device token to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type ReportInput struct {
	Region         Region
	DeviceToken    string
	OrganizationID string
	DeviceID       string
	Report         report.Report
}

// Answer is the whole answer to a report: data only, never a command.
type Answer struct {
	IntervalHours int
	LatestVersion string
	// FailingChecks is nil when the answer named none or named them off their bounds, and empty when
	// all checks pass.
	FailingChecks []FailingCheck
}

// FailingCheck is a built-in check of the region that the device fails. Its name is text from the
// network, shown as text only.
type FailingCheck struct {
	CheckID string `json:"checkId"`
	Name    string `json:"name"`
}

// Refusal is an answer of the region other than success.
type Refusal struct {
	Status     int
	Code       string
	Reason     string
	RetryAfter time.Duration
}

func (r *Refusal) Error() string {
	if r.Reason != "" {
		return fmt.Sprintf("region answered %d %s: %s", r.Status, r.Code, r.Reason)
	}
	return fmt.Sprintf("region answered %d %s", r.Status, r.Code)
}

// SendReport sends one report with the device token of the device.
func (c *Client) SendReport(ctx context.Context, in ReportInput) (Answer, error) {
	if !ValidOrganizationID(in.OrganizationID) || !ValidDeviceID(in.DeviceID) {
		return Answer{}, errors.New("enrollment holds an organization or device ID off its pattern")
	}
	body, err := json.Marshal(in.Report)
	if err != nil {
		return Answer{}, err
	}
	if len(body) > maxReportBytes {
		return Answer{}, fmt.Errorf("report of %d bytes passes the limit of the region", len(body))
	}
	text, err := c.call(ctx, call{
		region: in.Region,
		method: http.MethodPost,
		path:   "/organizations/" + in.OrganizationID + "/devices/" + in.DeviceID + "/reports",
		bearer: in.DeviceToken,
		body:   body,
		want:   http.StatusOK,
	})
	if err != nil {
		return Answer{}, err
	}
	var answer struct {
		IntervalHours *int            `json:"intervalHours"`
		LatestVersion *string         `json:"latestVersion"`
		FailingChecks json.RawMessage `json:"failingChecks"`
	}
	if err := json.Unmarshal(text, &answer); err != nil {
		return Answer{}, errors.New("answer of the region is not JSON")
	}
	if answer.IntervalHours == nil || answer.LatestVersion == nil {
		return Answer{}, errors.New("answer of the region lacks the interval or the latest version")
	}
	out := Answer{IntervalHours: *answer.IntervalHours, FailingChecks: failingChecksOf(answer.FailingChecks)}
	if report.ValidVersion(*answer.LatestVersion) {
		out.LatestVersion = *answer.LatestVersion
	}
	return out, nil
}

// failingChecksOf takes the failing checks of an answer whole or not at all, so the menu never
// counts other failing checks than the region named.
func failingChecksOf(text json.RawMessage) []FailingCheck {
	var checks []FailingCheck
	if json.Unmarshal(text, &checks) != nil || checks == nil || len(checks) > maxFailingChecks {
		return nil
	}
	seen := map[string]bool{}
	for _, c := range checks {
		if !checkPattern.MatchString(c.CheckID) || seen[c.CheckID] || !plainText(c.Name, maxCheckNameLength) {
			return nil
		}
		seen[c.CheckID] = true
	}
	return checks
}

// plainText tells whether s is printable text of 1 to max characters, with no control or format
// character that could change how a menu line reads.
func plainText(s string, max int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

type SignOutInput struct {
	Region         Region
	DeviceToken    string
	OrganizationID string
	DeviceID       string
}

// SignOut asks the region to end the device token and record the sign-out of its person. It
// succeeds only when the region confirms the sign-out with its time. A retry with the token that
// the sign-out ended gets the same answer.
func (c *Client) SignOut(ctx context.Context, in SignOutInput) error {
	if !ValidOrganizationID(in.OrganizationID) || !ValidDeviceID(in.DeviceID) {
		return errors.New("enrollment holds an organization or device ID off its pattern")
	}
	text, err := c.call(ctx, call{
		region: in.Region,
		method: http.MethodPost,
		path:   "/organizations/" + in.OrganizationID + "/devices/" + in.DeviceID + "/sign-out",
		bearer: in.DeviceToken,
		body:   []byte("{}"),
		want:   http.StatusOK,
	})
	if err != nil {
		return err
	}
	var answer struct {
		SignedOutAt string `json:"signedOutAt"`
	}
	if err := json.Unmarshal(text, &answer); err != nil {
		return errors.New("answer of the region is not JSON")
	}
	if _, err := time.Parse(time.RFC3339, answer.SignedOutAt); err != nil {
		return errors.New("answer of the region lacks the time of the sign-out")
	}
	return nil
}

// call is one call of the agent to its region.
type call struct {
	region Region
	method string
	path   string
	// bearer is the device token or the session of host agent, or empty.
	bearer string
	// body is JSON, or nil.
	body []byte
	// want is the status of success. Any other status is a Refusal.
	want int
}

// call sends one call and gives the answer body of success, at most maxAnswerBytes of it. A cut
// answer of success is no JSON, so its caller fails to read it.
func (c *Client) call(ctx context.Context, in call) ([]byte, error) {
	var body io.Reader
	if in.body != nil {
		body = bytes.NewReader(in.body)
	}
	req, err := http.NewRequestWithContext(ctx, in.method, strings.TrimSuffix(in.region.APIOrigin, "/")+in.path, body)
	if err != nil {
		return nil, err
	}
	if in.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+in.bearer)
	}
	req.Header.Set("Origin", in.region.AppOrigin)
	if in.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TrustOrbitAgent/"+report.AgentVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != in.want {
		return nil, refusalOf(resp, text)
	}
	return text, nil
}

func refusalOf(resp *http.Response, text []byte) *Refusal {
	var body struct {
		Error struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		} `json:"error"`
	}
	// The code and the reason only name the refusal. A body that is not JSON leaves them empty.
	if json.Unmarshal(text, &body) != nil {
		body.Error.Code, body.Error.Reason = "", ""
	}
	r := &Refusal{Status: resp.StatusCode, Code: shortCode(body.Error.Code), Reason: shortCode(body.Error.Reason)}
	if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
		r.RetryAfter = min(time.Duration(seconds)*time.Second, MaxRetryAfter)
	}
	return r
}

var codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// shortCode keeps a refusal code only when it is one, so no text of the answer reaches a log.
func shortCode(s string) string {
	if codePattern.MatchString(s) {
		return s
	}
	return ""
}

// Unauthenticated tells whether the region no longer takes the device token.
func Unauthenticated(err error) bool {
	var r *Refusal
	return errors.As(err, &r) && r.Status == http.StatusUnauthorized
}

// Paused tells whether the organization of the device is read-only. The token stays.
func Paused(err error) bool {
	var r *Refusal
	return errors.As(err, &r) && r.Status == http.StatusForbidden
}

// Gone tells whether the region no longer knows the device or its organization. A 404 without the
// code of the region, as from a proxy or a missing route, is not one: it must never end a token.
func Gone(err error) bool {
	var r *Refusal
	return errors.As(err, &r) && r.Status == http.StatusNotFound && r.Code == "not_found"
}

// ClockRefused tells whether the region refused the time of the report.
func ClockRefused(err error) bool {
	var r *Refusal
	return errors.As(err, &r) && r.Status == http.StatusConflict && r.Code == "refused" && r.Reason == "clock"
}

// RetryAfter gives the wait that the region asked for, or 0.
func RetryAfter(err error) time.Duration {
	var r *Refusal
	if errors.As(err, &r) && r.Status == http.StatusTooManyRequests {
		return r.RetryAfter
	}
	return 0
}

const (
	firstRetry = time.Minute
	lastRetry  = 60 * time.Minute
)

// Backoff gives the wait before retry number attempt, from 0: full jitter over a bound that starts
// at 1 minute and doubles up to 60 minutes. The jitter spreads the retries of many devices after
// an outage of the region.
func Backoff(attempt int) time.Duration {
	bound := firstRetry
	for i := 0; i < attempt && bound < lastRetry; i++ {
		bound *= 2
	}
	bound = min(bound, lastRetry)
	return time.Duration(rand.Int64N(int64(bound))) + time.Second
}
