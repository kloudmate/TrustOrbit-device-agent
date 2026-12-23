package read

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const (
	pwpolicyCommand = "/usr/bin/pwpolicy -getaccountpolicies"
	passcodeProfile = "Library/Managed Preferences/com.apple.mobiledevice.passwordpolicy.plist"
)

// accountPolicies is the form of pwpolicy -getaccountpolicies: a line of text, then the property
// list.
func accountPolicies(body string) string {
	return "Getting global account policies\n" + string(plist(body).Data)
}

// contentPolicies holds password content policies, each a dict.
func contentPolicies(policies ...string) string {
	return `<key>policyCategoryPasswordContent</key><array>` + strings.Join(policies, "") + `</array>`
}

// minChars holds the one policy that pwpolicy writes for a minimum length.
func minChars(n int) string {
	return contentPolicies(minCharsPolicy(n))
}

func minCharsPolicy(n int) string {
	return fmt.Sprintf(`<dict><key>policyContent</key><string>policyAttributePassword matches '.{%d,}+'</string><key>policyIdentifier</key><string>com.apple.policy.legacy.minChars</string><key>policyParameters</key><dict><key>minimumLength</key><integer>%d</integer></dict></dict>`, n, n)
}

const alphanumeric = `<dict><key>policyContent</key><string>policyAttributePassword matches '(.*[A-Za-z].*){1,}+'</string><key>policyIdentifier</key><string>com.apple.policy.legacy.requiresAlpha</string><key>policyParameters</key><dict><key>minimumLetters</key><integer>1</integer></dict></dict>`

func TestPasswordPolicy(t *testing.T) {
	answer := func(text string) recordedCommand {
		return recordedCommand{result: commandResult{stdout: []byte(text)}}
	}
	cases := []struct {
		name   string
		change func(m *recordedMac)
		want   *int
		cause  string
	}{
		{"a global policy of 8", func(*recordedMac) {}, length(8), ""},
		{"a global policy of 6", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(minChars(6)))
		}, length(6), ""},
		{"no policy is 0", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(""))
		}, length(0), ""},
		{"an empty list of content policies is 0", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies()))
		}, length(0), ""},
		{"a content policy that sets no length is 0", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(alphanumeric)))
		}, length(0), ""},
		{"the longest of several policies wins", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(minCharsPolicy(9), alphanumeric, minCharsPolicy(12))))
		}, length(12), ""},
		{"a length in the content rule alone counts", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(`<dict><key>policyContent</key><string>policyAttributePassword matches '.{10,}'</string></dict>`)))
		}, length(10), ""},
		{"the profile wins when it is longer", func(m *recordedMac) {
			m.files[passcodeProfile] = plist(`<key>minLength</key><integer>14</integer><key>requireAlphanumeric</key><true/>`)
		}, length(14), ""},
		{"the global policy wins when it is longer", func(m *recordedMac) {
			m.files[passcodeProfile] = plist(`<key>minLength</key><integer>4</integer>`)
		}, length(8), ""},
		{"only a profile", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(""))
			m.files[passcodeProfile] = plist(`<key>minLength</key><integer>8</integer>`)
		}, length(8), ""},
		{"a profile without minLength sets none", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(""))
			m.files[passcodeProfile] = plist(`<key>allowSimple</key><false/>`)
		}, length(0), ""},
		{"pwpolicy that does not run is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = recordedCommand{err: errors.New("signal: killed")}
		}, nil, "pwpolicy_run"},
		{"pwpolicy that fails is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = recordedCommand{result: commandResult{exit: 1}}
		}, nil, "pwpolicy_exit"},
		{"pwpolicy without a property list is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer("Getting global account policies\n")
		}, nil, "pwpolicy_output"},
		{"a broken property list is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer("Getting global account policies\n<?xml version=\"1.0\"?><plist><dict><key>policyCategoryPasswordContent</key>")
		}, nil, "pwpolicy_output"},
		{"content policies that are no list are null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(`<key>policyCategoryPasswordContent</key><string>8</string>`))
		}, nil, "pwpolicy_output"},
		{"a policy that is no dict is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(`<string>8</string>`)))
		}, nil, "pwpolicy_output"},
		{"a minimumLength that is text is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(`<dict><key>policyParameters</key><dict><key>minimumLength</key><string>8</string></dict></dict>`)))
		}, nil, "pwpolicy_output"},
		{"a minimumLength past the list is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(minChars(257)))
		}, nil, "pwpolicy_output"},
		{"a content rule past the list is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(`<dict><key>policyContent</key><string>policyAttributePassword matches '.{300,}'</string></dict>`)))
		}, nil, "pwpolicy_output"},
		{"a length rule of another form is null", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(`<dict><key>policyContent</key><string>policyAttributePassword matches '^.{12,}$'</string></dict>`)))
		}, nil, "pwpolicy_output"},
		{"a minimumLength wins over a length rule of another form", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(contentPolicies(`<dict><key>policyContent</key><string>policyAttributePassword matches '^.{12,}$'</string><key>policyParameters</key><dict><key>minimumLength</key><integer>12</integer></dict></dict>`)))
		}, length(12), ""},
		{"an unreadable profile is null", func(m *recordedMac) {
			m.unreadable["/"+passcodeProfile] = true
		}, nil, "profile_read"},
		{"a minLength that is not whole is null", func(m *recordedMac) {
			m.files[passcodeProfile] = plist(`<key>minLength</key><real>8.5</real>`)
		}, nil, "profile_value"},
		{"a negative minLength is null", func(m *recordedMac) {
			m.files[passcodeProfile] = plist(`<key>minLength</key><integer>-1</integer>`)
		}, nil, "profile_value"},
		{"an unreadable profile hides a global policy", func(m *recordedMac) {
			m.commands[pwpolicyCommand] = answer(accountPolicies(minChars(20)))
			m.unreadable["/"+passcodeProfile] = true
		}, nil, "profile_read"},
	}
	for _, c := range cases {
		m := newRecordedMac()
		c.change(m)
		got := passwordPolicy(context.Background(), m)
		if !reflect.DeepEqual(got.length, c.want) || got.cause != c.cause {
			t.Errorf("%s: length %v cause %q, want %v %q", c.name, lengthText(got.length), got.cause, lengthText(c.want), c.cause)
		}
	}
}

func lengthText(n *int) string {
	if n == nil {
		return "null"
	}
	return fmt.Sprint(*n)
}
