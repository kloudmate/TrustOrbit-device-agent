package region

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// nonce is a code nonce of the region: 32 random bytes in base64url.
const nonce = "bm9uY2Ugb2YgdGhlIGNvZGUgcmVxdWVzdCBvZiB0aGU"

const signInAnswer = `{"sessionToken":"session-token","expiresAt":"2026-12-16T10:10:00.000Z","organization":{"id":"` + orgID + `","name":"Example"},"person":{"name":"Anna","email":"anna@example.test"}}`

type signInCall struct {
	method, path, authorization, origin string
	body                                map[string]any
}

// stubSignIn answers each call with the status and body of its path.
func stubSignIn(t *testing.T, answers map[string]struct {
	status int
	body   string
}) (Region, *[]signInCall) {
	t.Helper()
	var calls []signInCall
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := signInCall{method: r.Method, path: r.URL.Path, authorization: r.Header.Get("Authorization"), origin: r.Header.Get("Origin")}
		text, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(text, &c.body)
		calls = append(calls, c)
		a, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(server.Close)
	return Region{Name: "us", APIOrigin: server.URL, AppOrigin: "https://app.example.test"}, &calls
}

type answerOf = struct {
	status int
	body   string
}

func TestSignInCalls(t *testing.T) {
	r, calls := stubSignIn(t, map[string]answerOf{
		"/sign-in/providers":                          {200, `{"providers":["google","microsoft","Bad One"]}`},
		"/agent/sign-in/sso":                          {200, `{"authorizationUrl":"https://accounts.example.test/auth?x=1"}`},
		"/agent/sign-in/token":                        {200, signInAnswer},
		"/agent/sign-in/code":                         {202, `{"nextCodeAt":"2026-12-16T10:01:00.000Z","nonce":"` + nonce + `"}`},
		"/agent/sign-in/code/verify":                  {200, signInAnswer},
		"/organizations/" + orgID + "/devices/enroll": {200, `{"deviceId":"` + deviceID + `","organizationId":"` + orgID + `","deviceToken":"` + token + `","intervalHours":24,"latestVersion":"0.2.0"}`},
	})
	c, ctx := NewClient(), context.Background()
	providers, err := c.Providers(ctx, r)
	if err != nil || len(providers) != 2 {
		t.Errorf("providers %v %v", providers, err)
	}
	address, err := c.StartSSO(ctx, SSOStart{Region: r, Provider: "google", Port: 50123, State: "state", CodeChallenge: "challenge"})
	if err != nil || address != "https://accounts.example.test/auth?x=1" {
		t.Errorf("sso %q %v", address, err)
	}
	if in, err := c.TradeCode(ctx, CodeTrade{Region: r, Code: "code", CodeVerifier: "verifier", Port: 50123}); err != nil || in.SessionToken != "session-token" || in.Organization.ID != orgID || in.Person.Name != "Anna" {
		t.Errorf("trade %+v %v", in, err)
	}
	got, err := c.RequestCode(ctx, r, "anna@example.test")
	if err != nil || got != nonce {
		t.Errorf("code %q %v", got, err)
	}
	if in, err := c.VerifyCode(ctx, CodeTry{Region: r, Email: "anna@example.test", Code: "123456", Nonce: got}); err != nil || in.SessionToken != "session-token" {
		t.Errorf("verify %+v %v", in, err)
	}
	enrolled, err := c.Enroll(ctx, EnrollInput{Region: r, SessionToken: "session-token", Organization: orgID, HardwareFingerprint: "d", PublicKey: "k", Proof: "p", Name: "Anna's MacBook",
		OS: report.OS{Family: report.MacOS, Version: "14.5", Build: "23F79", Arch: report.ARM64}, AgentVersion: "0.1.0", Move: true})
	if err != nil || enrolled.DeviceID != deviceID || enrolled.DeviceToken != token || enrolled.LatestVersion != "0.2.0" {
		t.Errorf("enroll %+v %v", enrolled, err)
	}
	for _, call := range *calls {
		if call.origin != "https://app.example.test" {
			t.Errorf("%s without the app origin", call.path)
		}
		want := ""
		if call.path == "/organizations/"+orgID+"/devices/enroll" {
			want = "Bearer session-token"
		}
		if call.authorization != want {
			t.Errorf("%s carried authorization %q", call.path, call.authorization)
		}
	}
	sso := (*calls)[1].body
	if sso["codeChallengeMethod"] != "S256" || sso["port"] != float64(50123) || sso["email"] != nil {
		t.Errorf("sso body %v", sso)
	}
	verify := (*calls)[4].body
	if verify["nonce"] != nonce || verify["code"] != "123456" || len(verify) != 3 {
		t.Errorf("verify body %v", verify)
	}
	enroll := (*calls)[5].body
	if enroll["move"] != true || enroll["os"].(map[string]any)["edition"] != nil || len(enroll) != 7 ||
		enroll["hardwareFingerprint"] != "d" {
		t.Errorf("enroll body %v", enroll)
	}
}

// A request with no nonce, or with one off its shape or of another type, gives none, and a try with none sends none.
func TestCodeWithNoNonce(t *testing.T) {
	c, ctx := NewClient(), context.Background()
	for name, body := range map[string]string{
		"no nonce":            `{"nextCodeAt":"2026-12-16T10:01:00.000Z"}`,
		"a short nonce":       `{"nextCodeAt":"2026-12-16T10:01:00.000Z","nonce":"` + nonce[1:] + `"}`,
		"a long nonce":        `{"nextCodeAt":"2026-12-16T10:01:00.000Z","nonce":"` + nonce + `A"}`,
		"a nonce off base64":  `{"nextCodeAt":"2026-12-16T10:01:00.000Z","nonce":"` + nonce[1:] + `/"}`,
		"a nonce of a number": `{"nextCodeAt":"2026-12-16T10:01:00.000Z","nonce":1}`,
		"a null nonce":        `{"nextCodeAt":"2026-12-16T10:01:00.000Z","nonce":null}`,
	} {
		r, _ := stubSignIn(t, map[string]answerOf{"/agent/sign-in/code": {202, body}})
		got, err := c.RequestCode(ctx, r, "anna@example.test")
		if err != nil || got != "" {
			t.Errorf("%s gave %q %v", name, got, err)
		}
	}
	r, calls := stubSignIn(t, map[string]answerOf{"/agent/sign-in/code/verify": {200, signInAnswer}})
	if _, err := c.VerifyCode(ctx, CodeTry{Region: r, Email: "anna@example.test", Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if body := (*calls)[0].body; len(body) != 2 || body["nonce"] != nil {
		t.Errorf("verify body %v", body)
	}
}

func TestSignInRefusesBadAnswers(t *testing.T) {
	c, ctx := NewClient(), context.Background()
	for name, body := range map[string]string{
		"an address that is not https": `{"authorizationUrl":"javascript:alert(1)"}`,
		"a plain http address":         `{"authorizationUrl":"http://accounts.example.test/auth"}`,
	} {
		r, _ := stubSignIn(t, map[string]answerOf{"/agent/sign-in/sso": {200, body}})
		if _, err := c.StartSSO(ctx, SSOStart{Region: r, Provider: "google"}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	for name, body := range map[string]string{
		"no session":                  `{"sessionToken":"","organization":{"id":"` + orgID + `"}}`,
		"an organization off pattern": `{"sessionToken":"s","organization":{"id":"org_1"}}`,
	} {
		r, _ := stubSignIn(t, map[string]answerOf{"/agent/sign-in/code/verify": {200, body}})
		if _, err := c.VerifyCode(ctx, CodeTry{Region: r, Email: "a@example.test", Code: "123456"}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	r, _ := stubSignIn(t, map[string]answerOf{"/organizations/" + orgID + "/devices/enroll": {200, `{"deviceId":"` + deviceID + `","organizationId":"org_2a3b4c5d6e7f8x","deviceToken":"t"}`}})
	if _, err := c.Enroll(ctx, EnrollInput{Region: r, Organization: orgID}); err == nil {
		t.Error("an enrollment of another organization was taken")
	}
}

func TestRefusalCode(t *testing.T) {
	r, _ := stubSignIn(t, map[string]answerOf{
		"/organizations/" + orgID + "/devices/enroll": {409, `{"error":{"code":"refused","reason":"move_needs_confirmation"}}`},
		"/agent/sign-in/code/verify":                  {401, `{"error":{"code":"unauthenticated"}}`},
	})
	c, ctx := NewClient(), context.Background()
	if _, err := c.Enroll(ctx, EnrollInput{Region: r, Organization: orgID}); RefusalCode(err) != "move_needs_confirmation" {
		t.Errorf("enroll refusal %v", err)
	}
	if _, err := c.VerifyCode(ctx, CodeTry{Region: r, Email: "a@example.test", Code: "1"}); RefusalCode(err) != "unauthenticated" {
		t.Errorf("verify refusal %v", err)
	}
}
