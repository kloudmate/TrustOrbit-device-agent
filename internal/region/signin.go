package region

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// SignIn is the session of host agent that a sign-in gives. It reaches only the enrollment, lasts
// 10 minutes and ends at the enrollment.
type SignIn struct {
	SessionToken string
	Organization Organization
	Person       Person
}

type Organization struct {
	ID   string
	Name string
}

type Person struct {
	Name  string
	Email string
}

type SSOStart struct {
	Region   Region
	Provider string
	// Email is the login hint, or empty.
	Email string
	Port  int
	// State and CodeChallenge bind the code of the region to this sign-in of the user part.
	State         string
	CodeChallenge string
}

type CodeTrade struct {
	Region       Region
	Code         string
	CodeVerifier string
	Port         int
}

// CodeTry is a try of an emailed code. Nonce is the nonce that the request of the code gave, or
// empty.
type CodeTry struct {
	Region Region
	Email  string
	Code   string
	Nonce  string
}

type EnrollInput struct {
	Region              Region
	SessionToken        string
	Organization        string
	HardwareFingerprint string
	PublicKey           string
	Proof               string
	Name                string
	OS                  report.OS
	AgentVersion        string
	Move                bool
}

// Enrollment is the answer of an enrollment. The device token goes to the service, and to no other
// place.
type Enrollment struct {
	DeviceID       string
	OrganizationID string
	DeviceToken    string
	IntervalHours  int
	LatestVersion  string
}

const (
	maxNameBytes  = 512
	maxTokenBytes = 512
)

var (
	providerPattern = regexp.MustCompile(`^[a-z]{1,32}$`)
	// noncePattern is the shape of a code nonce: 32 random bytes in base64url.
	noncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// Providers gives the providers of single sign-on that the region offers.
func (c *Client) Providers(ctx context.Context, r Region) ([]string, error) {
	text, err := c.call(ctx, call{region: r, method: http.MethodGet, path: "/sign-in/providers", want: http.StatusOK})
	if err != nil {
		return nil, err
	}
	var answer struct {
		Providers []string `json:"providers"`
	}
	if err := json.Unmarshal(text, &answer); err != nil {
		return nil, errors.New("answer of the region is not JSON")
	}
	var providers []string
	for _, p := range answer.Providers {
		if providerPattern.MatchString(p) {
			providers = append(providers, p)
		}
	}
	return providers, nil
}

// StartSSO starts a sign-in with a provider, and gives the address of the provider to open in the
// tab of the local page. Only an https address is taken.
func (c *Client) StartSSO(ctx context.Context, in SSOStart) (string, error) {
	body := map[string]any{
		"provider":            in.Provider,
		"port":                in.Port,
		"state":               in.State,
		"codeChallenge":       in.CodeChallenge,
		"codeChallengeMethod": "S256",
	}
	if in.Email != "" {
		body["email"] = in.Email
	}
	var answer struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if err := c.callJSON(ctx, call{region: in.Region, method: http.MethodPost, path: "/agent/sign-in/sso", want: http.StatusOK}, body, &answer); err != nil {
		return "", err
	}
	u, err := url.Parse(answer.AuthorizationURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(answer.AuthorizationURL) > 4096 {
		return "", errors.New("the region gave no https address of the provider")
	}
	return answer.AuthorizationURL, nil
}

// TradeCode trades the code that the provider sign-in gave for a session of host agent.
func (c *Client) TradeCode(ctx context.Context, in CodeTrade) (SignIn, error) {
	body := map[string]any{"code": in.Code, "codeVerifier": in.CodeVerifier, "port": in.Port}
	return c.signIn(ctx, call{region: in.Region, method: http.MethodPost, path: "/agent/sign-in/token", want: http.StatusOK}, body)
}

// RequestCode asks the region to email a sign-in code, and gives the nonce of the request, or empty.
// The nonce ties the code to this request: past the ceiling of wrong codes of the email, the region
// holds a try with it only by the wait of its own address and the wrong tries of its code, so a
// stranger cannot keep the person waiting. A nonce off its shape is taken as none, since it only
// shortens a wait.
func (c *Client) RequestCode(ctx context.Context, r Region, email string) (string, error) {
	var answer struct {
		NextCodeAt string          `json:"nextCodeAt"`
		Nonce      json.RawMessage `json:"nonce"`
	}
	if err := c.callJSON(ctx, call{region: r, method: http.MethodPost, path: "/agent/sign-in/code", want: http.StatusAccepted}, map[string]any{"email": email}, &answer); err != nil {
		return "", err
	}
	var nonce string
	if json.Unmarshal(answer.Nonce, &nonce) != nil || !noncePattern.MatchString(nonce) {
		return "", nil
	}
	return nonce, nil
}

// VerifyCode trades an emailed code for a session of host agent.
func (c *Client) VerifyCode(ctx context.Context, in CodeTry) (SignIn, error) {
	body := map[string]any{"email": in.Email, "code": in.Code}
	if in.Nonce != "" {
		body["nonce"] = in.Nonce
	}
	return c.signIn(ctx, call{region: in.Region, method: http.MethodPost, path: "/agent/sign-in/code/verify", want: http.StatusOK}, body)
}

func (c *Client) signIn(ctx context.Context, in call, body any) (SignIn, error) {
	var answer struct {
		SessionToken string `json:"sessionToken"`
		Organization struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"organization"`
		Person struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"person"`
	}
	if err := c.callJSON(ctx, in, body, &answer); err != nil {
		return SignIn{}, err
	}
	switch {
	case answer.SessionToken == "" || len(answer.SessionToken) > maxTokenBytes:
		return SignIn{}, errors.New("the region gave no session")
	case !ValidOrganizationID(answer.Organization.ID):
		return SignIn{}, errors.New("the region gave an organization ID off its pattern")
	case len(answer.Organization.Name) > maxNameBytes || len(answer.Person.Name) > maxNameBytes || len(answer.Person.Email) > maxNameBytes:
		return SignIn{}, errors.New("the region gave a name past its bound")
	}
	return SignIn{
		SessionToken: answer.SessionToken,
		Organization: Organization{ID: answer.Organization.ID, Name: answer.Organization.Name},
		Person:       Person{Name: answer.Person.Name, Email: answer.Person.Email},
	}, nil
}

// Enroll enrolls the device with the session of host agent.
func (c *Client) Enroll(ctx context.Context, in EnrollInput) (Enrollment, error) {
	if !ValidOrganizationID(in.Organization) {
		return Enrollment{}, errors.New("organization ID off its pattern")
	}
	body := map[string]any{
		"hardwareFingerprint": in.HardwareFingerprint,
		"publicKey":           in.PublicKey,
		"proof":               in.Proof,
		"name":                in.Name,
		"os":                  in.OS,
		"agentVersion":        in.AgentVersion,
		"move":                in.Move,
	}
	var answer struct {
		DeviceID       string `json:"deviceId"`
		OrganizationID string `json:"organizationId"`
		DeviceToken    string `json:"deviceToken"`
		IntervalHours  int    `json:"intervalHours"`
		LatestVersion  string `json:"latestVersion"`
	}
	enroll := call{region: in.Region, method: http.MethodPost, path: "/organizations/" + in.Organization + "/devices/enroll", bearer: in.SessionToken, want: http.StatusOK}
	if err := c.callJSON(ctx, enroll, body, &answer); err != nil {
		return Enrollment{}, err
	}
	if !ValidDeviceID(answer.DeviceID) || answer.OrganizationID != in.Organization || answer.DeviceToken == "" || len(answer.DeviceToken) > maxTokenBytes {
		return Enrollment{}, errors.New("the region gave an enrollment off its pattern")
	}
	out := Enrollment{
		DeviceID:       answer.DeviceID,
		OrganizationID: answer.OrganizationID,
		DeviceToken:    answer.DeviceToken,
		IntervalHours:  answer.IntervalHours,
	}
	if report.ValidVersion(answer.LatestVersion) {
		out.LatestVersion = answer.LatestVersion
	}
	return out, nil
}

func (c *Client) callJSON(ctx context.Context, in call, body, into any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	in.body = encoded
	text, err := c.call(ctx, in)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(text, into); err != nil {
		return errors.New("answer of the region is not JSON")
	}
	return nil
}

// RefusalCode gives the reason of a refusal with the code refused, such as move_needs_confirmation, or
// the code of another refusal.
func RefusalCode(err error) string {
	var r *Refusal
	if !errors.As(err, &r) {
		return ""
	}
	if r.Code == "refused" && r.Reason != "" {
		return r.Reason
	}
	return r.Code
}
