package read

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

const (
	pwpolicyPath = "/usr/bin/pwpolicy"
	// passcodePolicyDomain is the domain of the Passcode payload of a configuration profile.
	passcodePolicyDomain = "com.apple.mobiledevice.passwordpolicy"
)

// lengthContentPattern is the rule that sets a minimum length in the policy content of an
// account policy, such as policyAttributePassword matches '.{8,}+'. A content rule with no length
// of the form .{ sets no length.
var lengthContentPattern = regexp.MustCompile(`^\s*policyAttributePassword\s+matches\s+'\.\{([0-9]{1,3}),[0-9]{0,3}\}\+?'\s*$`)

// passwordPolicy reads the minimum password length that macOS enforces for local sign-in: the
// global account policy, read as root, and the Passcode payload of a configuration profile. The
// longer one wins, and no policy is 0. One source that cannot be read makes the value null, as
// the other alone could be shorter than what the Mac enforces.
func passwordPolicy(ctx context.Context, sys macSystem) lengthRead {
	global, cause := accountPolicyLength(ctx, sys)
	if cause != "" {
		return lengthRead{cause: cause}
	}
	profile, cause := passcodeProfileLength(ctx, sys)
	if cause != "" {
		return lengthRead{cause: cause}
	}
	n := max(global, profile)
	return lengthRead{length: &n}
}

// accountPolicyLength reads the global account policies. pwpolicy prints a line of text before
// the property list, so the list starts at its XML header.
func accountPolicyLength(ctx context.Context, sys macSystem) (int, string) {
	out, err := sys.command(ctx, pwpolicyPath, "-getaccountpolicies")
	if err != nil {
		return 0, "pwpolicy_run"
	}
	if out.exit != 0 {
		return 0, "pwpolicy_exit"
	}
	start := bytes.Index(out.stdout, []byte("<?xml"))
	if start < 0 {
		return 0, "pwpolicy_output"
	}
	dict, err := parsePlist(out.stdout[start:])
	if err != nil {
		return 0, "pwpolicy_output"
	}
	n, err := contentPoliciesLength(dict)
	if err != nil {
		return 0, "pwpolicy_output"
	}
	return n, ""
}

// contentPoliciesLength gives the longest minimum of the password content policies. A policy
// names its minimum in policyParameters as minimumLength, or else in its content rule.
func contentPoliciesLength(dict plistDict) (int, error) {
	policies, ok := dict.array("policyCategoryPasswordContent")
	if !ok {
		if _, held := dict["policyCategoryPasswordContent"]; held {
			return 0, errPlistType
		}
		return 0, nil
	}
	longest := 0
	for _, policy := range policies {
		if policy.kind != "dict" || policy.dict == nil {
			return 0, errPlistType
		}
		n, err := policyLength(policy.dict)
		if err != nil {
			return 0, err
		}
		longest = max(longest, n)
	}
	return longest, nil
}

func policyLength(policy plistDict) (int, error) {
	if params, ok := policy.dict("policyParameters"); ok {
		n, held, err := lengthOf(params, "minimumLength")
		if err != nil || held {
			return n, err
		}
	}
	content, _ := policy.text("policyContent")
	m := lengthContentPattern.FindStringSubmatch(content)
	if m == nil {
		// A length rule of another form is not a value: the read never takes it as no length.
		if strings.Contains(content, ".{") {
			return 0, errors.New("length rule of another form")
		}
		return 0, nil
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n > report.MaxPasswordMinLength {
		return 0, errors.New("policy length passes its bound")
	}
	return n, nil
}

// passcodeProfileLength reads minLength of the Passcode payload that a profile installs for the
// device. No profile, or one without minLength, sets no minimum.
func passcodeProfileLength(ctx context.Context, sys macSystem) (int, string) {
	dict, err := readPlist(ctx, sys, filepath.Join(managedPreferences, passcodePolicyDomain+".plist"))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, ""
	}
	if err != nil {
		return 0, "profile_read"
	}
	n, _, err := lengthOf(dict, "minLength")
	if err != nil {
		return 0, "profile_value"
	}
	return n, ""
}

// lengthOf gives a whole number from 0 to report.MaxPasswordMinLength. Any other value is an error.
func lengthOf(dict plistDict, key string) (int, bool, error) {
	n, held, err := dict.number(key)
	if err != nil || !held {
		return 0, held, err
	}
	if n < 0 || n > report.MaxPasswordMinLength || n != math.Trunc(n) {
		return 0, true, errors.New("policy length passes its bound")
	}
	return int(n), true, nil
}
