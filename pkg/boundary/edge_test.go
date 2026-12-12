package boundary_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/truvity/aws-structure/pkg/boundary"
)

const edgeName = "bound@tech-edge-installation"

// edgeSpec is currentSpec with the edge installation boundary named, and
// delegated by the role admin boundary.
func edgeSpec() boundary.Spec {
	s := currentSpec()
	s.Names.EdgeInstallation = edgeName
	s.Hierarchy[0].Delegates = append(s.Hierarchy[0].Delegates, edgeName)
	s.Hierarchy = append(s.Hierarchy, boundary.Entry{Name: edgeName})

	return s
}

func TestEdgeInstallationGolden(t *testing.T) {
	goldenIndented(t, filepath.Join("current", "final-member-tech-edge-installation.json"), docs(t, edgeSpec())[edgeName])
}

func TestEdgeInstallationFitsTheManagedPolicyLimit(t *testing.T) {
	ds := docs(t, edgeSpec())

	for _, name := range []string{edgeName, "bound@role-admin"} {
		if n := len(strings.Join(strings.Fields(ds[name]), "")); n > maxPolicyChars {
			t.Errorf("%s is %d characters, over IAM's %d", name, n, maxPolicyChars)
		}
	}
}

// Naming the boundary adds one document and one delegation, and changes no
// other document.
func TestEdgeInstallationChangesNoOtherDocument(t *testing.T) {
	before, after := docs(t, currentSpec()), docs(t, edgeSpec())

	if len(after) != len(before)+1 {
		t.Errorf("%d documents, want %d", len(after), len(before)+1)
	}

	for name, doc := range before {
		if name != "bound@role-admin" && after[name] != doc {
			t.Errorf("%s changed", name)
		}
	}

	es := edgeSpec()
	if got := es.DelegateARNs("bound@role-admin"); !slices.Contains(got, "arn:part:iam::*:policy/"+edgeName) {
		t.Errorf("role-admin does not delegate the edge installation boundary: %v", got)
	}

	ps, err := boundary.Policies(edgeSpec())
	if err != nil {
		t.Fatal(err)
	}

	if last := ps[len(ps)-1].Name; last != edgeName {
		t.Errorf("last document is %s, want %s", last, edgeName)
	}
}

// The boundary is an allowlist of statements on the installation tag, each
// guarded against an empty tag.
func TestEdgeInstallationAllowsOnlySigningKeysAndItemsOfItsOwnInstallation(t *testing.T) {
	doc := docs(t, edgeSpec())[edgeName]
	st := statements(t, doc)

	sign, derive, describe := st["AllowSignOwnSessionKeys"], st["AllowDeriveOwnWrappingKey"], st["AllowDescribeOwnInstallationKeys"]
	for sid, want := range map[string][]string{
		"sign":     {"kms:GetPublicKey", "kms:Sign"},
		"derive":   {"kms:DeriveSharedSecret", "kms:GetPublicKey"},
		"describe": {"kms:DescribeKey"},
	} {
		got := map[string]fullStatement{"sign": sign, "derive": derive, "describe": describe}[sid]
		if !slices.Equal(slices.Sorted(slices.Values(asList(got.Action))), want) {
			t.Errorf("%s actions %v, want exactly %v", sid, asList(got.Action), want)
		}
	}

	d := st["AllowDynamoDBOwnInstallationTables"]
	if want := []string{
		"dynamodb:BatchGetItem", "dynamodb:ConditionCheckItem", "dynamodb:DeleteItem", "dynamodb:GetItem",
		"dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem",
	}; !slices.Equal(slices.Sorted(slices.Values(asList(d.Action))), want) {
		t.Errorf("table actions %v, want exactly %v", asList(d.Action), want)
	}

	if r := asList(d.Resource); len(r) != 1 || r[0] != "arn:part:dynamodb:*:*:table/*" {
		t.Errorf("table statement reaches %v, want table/* (a table's indexes and streams included, gated by the table's tag; no stream action is allowed)", r)
	}

	for sid, s := range map[string]fullStatement{"sign": sign, "derive": derive, "describe": describe, "tables": d} {
		eq := s.Condition["StringEquals"]
		if eq["aws:ResourceTag/installation"] != "${aws:PrincipalTag/installation}" {
			t.Errorf("%s: condition %v, want the installation tag match, the account match and the non-empty guard", sid, s.Condition)
		}

		// Only the key floors add conditions: key spec and usage, and an alias.
		wantEq, wantOps := 2, 2
		if sid == "sign" || sid == "derive" {
			wantEq, wantOps = 4, 3
		}

		if len(eq) != wantEq || len(s.Condition) != wantOps {
			t.Errorf("%s: condition %v, want %d StringEquals keys under %d operators", sid, s.Condition, wantEq, wantOps)
		}

		// The resource is in the principal's own account.
		if eq["aws:ResourceAccount"] != "${aws:PrincipalAccount}" {
			t.Errorf("%s: no own-account condition: %v", sid, s.Condition)
		}

		// An empty or missing installation tag on the principal matches nothing.
		if len(s.Condition["StringLike"]) != 1 || s.Condition["StringLike"]["aws:PrincipalTag/installation"] != "?*" {
			t.Errorf("%s: no non-empty guard on the principal's installation tag: %v", sid, s.Condition)
		}
	}

	if len(st) != 7 {
		t.Errorf("%d statements, want the four allows and the three Denies", len(st))
	}

	if x := st["DenyIAM"]; x.Effect != "Deny" || !slices.Equal(asList(x.Action), []string{"iam:*"}) {
		t.Errorf("DenyIAM is %+v", x)
	}

	// No stream action, and no action that creates or changes a table or a key.
	for _, a := range actionsOfEffect(t, doc, "Allow") {
		if strings.Contains(a, "Stream") || strings.Contains(a, "Transact") {
			t.Errorf("allows %s: streams are not allowed, and a transaction is authorized by its item actions", a)
		}
	}

	// Nothing outside KMS and DynamoDB is allowed; the exact lists above keep
	// every key and table administration action out.
	for _, a := range actionsOfEffect(t, doc, "Allow") {
		if !strings.HasPrefix(a, "kms:") && !strings.HasPrefix(a, "dynamodb:") {
			t.Errorf("allows %s", a)
		}
	}
}

// A leaf: it cannot delegate, and the caller cannot reuse its name.
func TestEdgeInstallationIsALeafWithAnExactName(t *testing.T) {
	s := edgeSpec()
	s.Hierarchy[len(s.Hierarchy)-1].Delegates = []string{"bound@default"}

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), `leaf boundary "`+edgeName+`" must not have delegates`) {
		t.Errorf("a delegating edge installation boundary was accepted: %v", err)
	}

	s = edgeSpec()
	s.Names.EdgeInstallation = s.Names.ProjectWorkload

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "both named") {
		t.Errorf("a name shared with another boundary was accepted: %v", err)
	}

	s = edgeSpec()
	s.Extra = []boundary.Extra{{Name: edgeName}}
	s.ClassPrefix = "bound@tech-"

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "built-in boundary") {
		t.Errorf("an Extra with the name of the edge installation boundary was accepted: %v", err)
	}
}

// The access decision rests on tags, so the role cannot change any: not a
// role's (DenyIAM), not a key's or a table's, and not a session's.
func TestEdgeInstallationCannotChangeTheTagsItsAccessRestsOn(t *testing.T) {
	st := statements(t, docs(t, edgeSpec())[edgeName])

	// IAM: every action, so TagRole, UntagRole, TagUser, PutRolePermissionsBoundary
	// and DeleteRolePermissionsBoundary are all refused, on any role.
	if x := st["DenyIAM"]; x.Effect != "Deny" || !slices.Equal(asList(x.Action), []string{"iam:*"}) ||
		!slices.Equal(asList(x.Resource), []string{"*"}) || len(x.Condition) != 0 {
		t.Errorf("DenyIAM is %+v", x)
	}

	// Keys and tables: tag and untag, without a condition on the tag key.
	k := st["DenyTagChangeOnKeysAndTables"]
	want := []string{"dynamodb:TagResource", "dynamodb:UntagResource", "kms:TagResource", "kms:UntagResource"}

	if k.Effect != "Deny" || !slices.Equal(slices.Sorted(slices.Values(asList(k.Action))), want) {
		t.Errorf("DenyTagChangeOnKeysAndTables is %+v, want a Deny of exactly %v", k, want)
	}

	if !slices.Equal(asList(k.Resource), []string{"*"}) || len(k.Condition) != 0 {
		t.Errorf("DenyTagChangeOnKeysAndTables is scoped: resource %v, condition %v", k.Resource, k.Condition)
	}

	// Sessions: sts:TagSession naming a protected key, matched without regard to case.
	x := st["DenySessionTagsOnProtectedKeys"]
	if x.Effect != "Deny" || !slices.Equal(asList(x.Action), []string{"sts:TagSession"}) || !slices.Equal(asList(x.Resource), []string{"*"}) {
		t.Errorf("DenySessionTagsOnProtectedKeys is %+v", x)
	}

	if len(x.Condition) != 1 {
		t.Fatalf("DenySessionTagsOnProtectedKeys condition %v, want one operator", x.Condition)
	}

	keys := asList(x.Condition["ForAnyValue:StringEqualsIgnoreCase"]["aws:TagKeys"])
	if wantKeys := []string{"installation", "customer", "cluster", "component", "project"}; !slices.Equal(keys, wantKeys) {
		t.Errorf("session tag guard covers %v, want %v", keys, wantKeys)
	}

	// The Denies are belt and braces: the allowlist reaches no tag, session or IAM action to begin with.
	for _, a := range actionsOfEffect(t, docs(t, edgeSpec())[edgeName], "Allow") {
		if strings.Contains(a, "Tag") || strings.HasPrefix(a, "sts:") || strings.HasPrefix(a, "iam:") {
			t.Errorf("allows %s", a)
		}
	}
}

// The tag Denies reach no other document: the other boundaries are unchanged.
func TestEdgeInstallationTagDeniesStayOnItsOwnBoundary(t *testing.T) {
	for name, doc := range docs(t, edgeSpec()) {
		if name == edgeName {
			continue
		}

		for _, sid := range []string{"DenyTagChangeOnKeysAndTables", "DenySessionTagsOnProtectedKeys"} {
			if strings.Contains(doc, sid) {
				t.Errorf("%s carries %s", name, sid)
			}
		}
	}
}

// The session may sign only with its installation's P-256 signing keys under
// the session alias space, and derive only with its P-384 key-agreement key
// under the wrapping alias, whatever else carries the installation tag.
func TestEdgeInstallationSessionKeyRequests(t *testing.T) {
	doc := docs(t, edgeSpec())[edgeName]

	// key is a request on a key of the session's own installation and account.
	key := func(action string, kv ...any) request {
		return call(action, keyARN, append([]any{
			"aws:PrincipalTag/installation", instAcme,
			"aws:ResourceTag/installation", instAcme,
		}, kv...)...)
	}
	signing := func(action string, aliases ...string) request {
		return key(action, "kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", aliases)
	}
	agreement := func(action string, aliases ...string) request {
		return key(action, "kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "KEY_AGREEMENT", "kms:ResourceAliases", aliases)
	}

	const (
		sessionAlias  = "alias/v/c/edge/session/k"
		wrappingAlias = "alias/v/c/edge/installation/wrapping"
		otherAlias    = "alias/v/c/edge/other/k"
	)

	runChecks(t, doc, []check{
		{"sign with a session signing key", signing("kms:Sign", sessionAlias), true, "AllowSignOwnSessionKeys"},
		{"sign with a key that has a second alias outside the space", signing("kms:Sign", otherAlias, sessionAlias), true, "AllowSignOwnSessionKeys"},
		{"read a session key's public half", signing("kms:GetPublicKey", sessionAlias), true, "AllowSignOwnSessionKeys"},
		{"sign on an RSA key", key("kms:Sign", "kms:KeySpec", "RSA_2048", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", []string{sessionAlias}), false, ""},
		{"sign with a P-256 key that has no alias", signing("kms:Sign"), false, ""},
		{"sign with a key whose only alias is outside the session space", signing("kms:Sign", otherAlias), false, ""},
		{"sign with the wrapping alias", signing("kms:Sign", wrappingAlias), false, ""},
		{
			"sign with a P-256 key of another usage",
			key("kms:Sign", "kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "KEY_AGREEMENT", "kms:ResourceAliases", []string{sessionAlias}),
			false,
			"",
		},
		{"sign with a P-384 key under the session alias", agreement("kms:Sign", sessionAlias), false, ""},
		{
			"public key of an RSA key",
			key("kms:GetPublicKey", "kms:KeySpec", "RSA_2048", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", []string{sessionAlias}),
			false,
			"",
		},

		{"derive with the wrapping key", agreement("kms:DeriveSharedSecret", wrappingAlias), true, "AllowDeriveOwnWrappingKey"},
		{"read the wrapping key's public half at start", agreement("kms:GetPublicKey", wrappingAlias), true, "AllowDeriveOwnWrappingKey"},
		{"derive with a P-384 key that has no alias", agreement("kms:DeriveSharedSecret"), false, ""},
		{"public key of a P-384 key that has no alias", agreement("kms:GetPublicKey"), false, ""},
		{"derive with a P-384 key under an alias outside the wrapping alias", agreement("kms:DeriveSharedSecret", sessionAlias), false, ""},
		{"derive with a P-256 signing key", signing("kms:DeriveSharedSecret", sessionAlias), false, ""},
		{"derive with a P-256 signing key under the wrapping alias", signing("kms:DeriveSharedSecret", wrappingAlias), false, ""},
		{
			"derive with a P-384 key of usage SIGN_VERIFY",
			key("kms:DeriveSharedSecret", "kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", []string{wrappingAlias}),
			false,
			"",
		},

		{"describe any key of the installation", key("kms:DescribeKey", "kms:KeySpec", "RSA_2048"), true, "AllowDescribeOwnInstallationKeys"},
		{
			"describe a key of another installation",
			call("kms:DescribeKey", keyARN, "aws:PrincipalTag/installation", instAcme, "aws:ResourceTag/installation", "other-edge-shop"),
			false,
			"",
		},

		{"sign with a key of another installation", call("kms:Sign", keyARN,
			"aws:PrincipalTag/installation", instAcme, "aws:ResourceTag/installation", "other-edge-shop",
			"kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", []string{sessionAlias}), false, ""},
		{"derive with a key of another installation", call("kms:DeriveSharedSecret", keyARN,
			"aws:PrincipalTag/installation", instAcme, "aws:ResourceTag/installation", "other-edge-shop",
			"kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "KEY_AGREEMENT", "kms:ResourceAliases", []string{wrappingAlias}), false, ""},
		{"sign with a key in another account", call("kms:Sign", keyARN,
			"aws:PrincipalTag/installation", instAcme, "aws:ResourceTag/installation", instAcme, "aws:ResourceAccount", "elsewhere",
			"kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", []string{sessionAlias}), false, ""},
		{"derive with a key in another account", call("kms:DeriveSharedSecret", keyARN,
			"aws:PrincipalTag/installation", instAcme, "aws:ResourceTag/installation", instAcme, "aws:ResourceAccount", "elsewhere",
			"kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "KEY_AGREEMENT", "kms:ResourceAliases", []string{wrappingAlias}), false, ""},
		{"sign with no installation tag on the principal", call("kms:Sign", keyARN,
			"aws:ResourceTag/installation", instAcme,
			"kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY", "kms:ResourceAliases", []string{sessionAlias}), false, ""},
	})
}
