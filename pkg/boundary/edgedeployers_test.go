package boundary_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/truvity/aws-structure/pkg/boundary"
)

const (
	deployerName = "bound@tech-edge-installation-deployer"
	keysName     = "bound@tech-edge-keys"
)

// edgeDeployersSpec is edgeSpec with the deployer and the vendor keys boundaries
// named and delegated by the role admin boundary. The deployer delegates the
// edge installation boundary, and only that.
func edgeDeployersSpec() boundary.Spec {
	s := edgeSpec()
	s.Names.EdgeInstallationDeployer = deployerName
	s.Names.EdgeKeys = keysName
	s.Hierarchy[0].Delegates = append(s.Hierarchy[0].Delegates, deployerName, keysName)
	s.Hierarchy = append(s.Hierarchy, boundary.Entry{Name: deployerName, Delegates: []string{edgeName}}, boundary.Entry{Name: keysName})

	return s
}

func TestEdgeDeployersGolden(t *testing.T) {
	ds := docs(t, edgeDeployersSpec())
	goldenIndented(t, filepath.Join("current", "final-member-tech-edge-installation-deployer.json"), ds[deployerName])
	goldenIndented(t, filepath.Join("current", "final-member-tech-edge-keys.json"), ds[keysName])
}

func TestEdgeDeployersFitTheManagedPolicyLimit(t *testing.T) {
	ds := docs(t, edgeDeployersSpec())

	for _, name := range []string{deployerName, keysName, "bound@role-admin"} {
		n := len(strings.Join(strings.Fields(ds[name]), ""))
		if n > maxPolicyChars {
			t.Errorf("%s is %d characters, over IAM's %d", name, n, maxPolicyChars)
		}

		t.Logf("%s: %d characters", name, n)
	}
}

// Naming the two boundaries adds two documents and two delegations, and changes
// no other document.
func TestEdgeDeployersChangeNoOtherDocument(t *testing.T) {
	before, after := docs(t, edgeSpec()), docs(t, edgeDeployersSpec())

	if len(after) != len(before)+2 {
		t.Errorf("%d documents, want %d", len(after), len(before)+2)
	}

	for name, doc := range before {
		if name != "bound@role-admin" && after[name] != doc {
			t.Errorf("%s changed", name)
		}
	}

	s := edgeDeployersSpec()
	for _, n := range []string{deployerName, keysName} {
		if got := s.DelegateARNs("bound@role-admin"); !slices.Contains(got, "arn:part:iam::*:policy/"+n) {
			t.Errorf("role-admin does not delegate %s: %v", n, got)
		}
	}

	ps, err := boundary.Policies(s)
	if err != nil {
		t.Fatal(err)
	}

	if n := len(ps); ps[n-2].Name != deployerName || ps[n-1].Name != keysName {
		t.Errorf("last documents are %s, %s, want %s, %s", ps[n-2].Name, ps[n-1].Name, deployerName, keysName)
	}
}

func TestEdgeDeployersSpecIsValidated(t *testing.T) {
	// The deployer delegates exactly the edge installation boundary.
	s := edgeDeployersSpec()
	s.Hierarchy[len(s.Hierarchy)-2].Delegates = []string{"bound@default"}

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), `must delegate to exactly "`+edgeName+`"`) {
		t.Errorf("a deployer delegating another boundary was accepted: %v", err)
	}

	s = edgeDeployersSpec()
	s.Hierarchy[len(s.Hierarchy)-2].Delegates = nil

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "must delegate to exactly") {
		t.Errorf("a deployer delegating nothing was accepted: %v", err)
	}

	// It needs the boundary it delegates to be named.
	s = edgeDeployersSpec()
	s.Names.EdgeInstallation = ""

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "needs Names.EdgeInstallation") {
		t.Errorf("a deployer without the edge installation boundary was accepted: %v", err)
	}

	// The vendor keys boundary is a leaf.
	s = edgeDeployersSpec()
	s.Hierarchy[len(s.Hierarchy)-1].Delegates = []string{"bound@default"}

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), `leaf boundary "`+keysName+`" must not have delegates`) {
		t.Errorf("a delegating vendor keys boundary was accepted: %v", err)
	}

	// Names are exact and not shared.
	s = edgeDeployersSpec()
	s.Names.EdgeKeys = deployerName

	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "both named") {
		t.Errorf("one name for two boundaries was accepted: %v", err)
	}

	// Naming either as an Extra clashes with the built-in name.
	for _, n := range []string{deployerName, keysName} {
		s = edgeDeployersSpec()
		s.Extra = []boundary.Extra{{Name: n}}
		s.ClassPrefix = "bound@tech-"

		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "built-in boundary") {
			t.Errorf("an Extra named %s was accepted: %v", n, err)
		}
	}
}

// The deployers carry no statement of the edge installation boundary and the
// other way round.
func TestEdgeDeployersAreTheirOwnDocuments(t *testing.T) {
	ds := docs(t, edgeDeployersSpec())

	for _, name := range []string{deployerName, keysName} {
		if ds[name] == ds[edgeName] {
			t.Errorf("%s is the edge installation document", name)
		}

		for _, sid := range []string{"AllowSignOwnSessionKeys", "AllowDeriveOwnWrappingKey", "AllowDynamoDBOwnInstallationTables"} {
			if strings.Contains(ds[name], sid) {
				t.Errorf("%s carries %s", name, sid)
			}
		}
	}

	for _, sid := range []string{"AllowCreateEdgeRole", "AllowCreateEdgeSigningKey"} {
		if strings.Contains(ds[edgeName], sid) {
			t.Errorf("the edge installation boundary carries %s", sid)
		}
	}
}

// ids of the example: an installation of vendor "acme" and customer "shop".
const (
	instAcme    = "acme-edge-shop"
	roleAcme    = "arn:part:iam::acct:role/devel-acme-edge-shop.app-session"
	boundaryARN = "arn:part:iam::acct:policy/" + edgeName
	keyARN      = "arn:part:kms:eu-central-1:acct:key/k1"
	tableAcme   = "arn:part:dynamodb:eu-central-1:acct:table/devel-acme-edge-shop-session"
)

var fiveTagKeys = []string{"installation", "customer", "cluster", "component", "project"}

func baseCtx() map[string][]string {
	return map[string][]string{
		"aws:PrincipalAccount": {"acct"},
		"aws:ResourceAccount":  {"acct"},
	}
}

// call builds a request in the example's account.
func call(action, resource string, kv ...any) request {
	r := request{action: action, resource: resource, ctx: baseCtx()}

	for i := 0; i < len(kv); i += 2 {
		switch v := kv[i+1].(type) {
		case string:
			r = r.with(kv[i].(string), v)
		case []string:
			r = r.with(kv[i].(string), v...)
		}
	}

	return r
}

type check struct {
	name  string
	req   request
	allow bool
	// by is the Sid of the statement that allows it, or that denies it; empty
	// where the request matches no statement at all.
	by string
}

func runChecks(t *testing.T, document string, checks []check) {
	t.Helper()

	for _, c := range checks {
		got, by := evaluate(t, document, c.req)
		if got != c.allow || (c.by != "" && by != c.by) {
			t.Errorf("%s: allowed=%v by %q, want allowed=%v by %q", c.name, got, by, c.allow, c.by)
		}
	}
}

func TestEdgeInstallationDeployerRequests(t *testing.T) {
	doc := docs(t, edgeDeployersSpec())[deployerName]

	newRole := func(extra ...any) request {
		return call("iam:CreateRole", roleAcme, append([]any{
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN,
		}, extra...)...)
	}
	existingRole := func(action string, extra ...any) request {
		return call(action, roleAcme, append([]any{"aws:ResourceTag/installation", instAcme}, extra...)...)
	}
	newKey := func(extra ...any) request {
		return call("kms:CreateKey", "*", append([]any{
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys,
			"kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "KEY_AGREEMENT", "kms:KeyOrigin", "AWS_KMS", "kms:MultiRegion", "false",
		}, extra...)...)
	}
	ownKey := func(action string, extra ...any) request {
		return call(action, keyARN, append([]any{"aws:ResourceTag/installation", instAcme, "kms:KeySpec", "ECC_NIST_P384"}, extra...)...)
	}
	newTable := func(extra ...any) request {
		return call("dynamodb:CreateTable", tableAcme, append([]any{
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys,
		}, extra...)...)
	}
	long := "acme-edge-" + strings.Repeat("c", 23) // 33 characters

	runChecks(t, doc, []check{
		// The installation's role: under the edge installation boundary, named from its tag.
		{"create the role", newRole(), true, "AllowCreateEdgeRole"},
		{
			"tag the role at creation",
			call("iam:TagRole", roleAcme, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys),
			true,
			"AllowTagEdgeRoleAtCreate",
		},
		{"role under another boundary", newRole("iam:PermissionsBoundary", "arn:part:iam::acct:policy/bound@default"), false, ""},
		{"role under the deployer boundary itself", newRole("iam:PermissionsBoundary", "arn:part:iam::acct:policy/"+deployerName), false, ""},
		{"role with no boundary", newRole().without("iam:PermissionsBoundary"), false, ""},
		{"role name not built from its tag", call("iam:CreateRole", "arn:part:iam::acct:role/devel-acme-edge-other.app-session",
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN), false, ""},
		{"role named for any other purpose", call("iam:CreateRole", "arn:part:iam::acct:role/devel-acme-edge-shop.eso",
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN), false, ""},
		{"role with an installation tag of no shape", call("iam:CreateRole", "arn:part:iam::acct:role/devel-acme-shop.app-session",
			"aws:RequestTag/installation", "acme-shop", "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN), false, ""},
		{"role with a vendor and no customer", call("iam:CreateRole", "arn:part:iam::acct:role/devel-acme-edge-.app-session",
			"aws:RequestTag/installation", "acme-edge-", "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN), false, ""},
		{"role with an installation tag over 32 characters", call("iam:CreateRole", "arn:part:iam::acct:role/devel-"+long+".app-session",
			"aws:RequestTag/installation", long, "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN), false, ""},
		{"role with a sixth tag key", newRole("aws:TagKeys", append([]string{"owner"}, fiveTagKeys...)), false, ""},
		{"role with the tag key in another case", newRole("aws:TagKeys", []string{"Installation", "customer", "cluster", "component", "project"}), false, ""},
		{"role with no installation tag", newRole().without("aws:RequestTag/installation"), false, ""},
		{"role under a path", call("iam:CreateRole", "arn:part:iam::acct:role/edge-keys/devel-acme-edge-shop.app-session",
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "iam:PermissionsBoundary", boundaryARN), false, "DenyRoleWithPath"},

		// A role it made: trust, policies, delete, pass; not the boundary, not the tag.
		{"update the trust of its role", existingRole("iam:UpdateAssumeRolePolicy"), true, "AllowManageEdgeRole"},
		{"put a policy on its role", existingRole("iam:PutRolePolicy", "iam:PermissionsBoundary", boundaryARN), true, "AllowEdgeRolePolicies"},
		{"delete an inline policy of its role", existingRole("iam:DeleteRolePolicy", "iam:PermissionsBoundary", boundaryARN), true, "AllowEdgeRolePolicies"},
		{
			"attach a managed policy to its role",
			existingRole("iam:AttachRolePolicy", "iam:PermissionsBoundary", boundaryARN, "iam:PolicyARN", "arn:part:iam::aws:policy/AdministratorAccess"),
			false,
			"",
		},
		{"detach a managed policy from its role", existingRole("iam:DetachRolePolicy", "iam:PermissionsBoundary", boundaryARN), false, ""},
		{"create a managed policy", call("iam:CreatePolicy", "arn:part:iam::acct:policy/devel-acme-edge-shop.app-session-policy"), false, ""},
		{"put a policy on a role that has no boundary", existingRole("iam:PutRolePolicy"), false, ""},
		{
			"put a policy on a role under another boundary",
			existingRole("iam:PutRolePolicy", "iam:PermissionsBoundary", "arn:part:iam::acct:policy/bound@default"),
			false,
			"",
		},
		{
			"delete a policy of a role under another boundary",
			existingRole("iam:DeleteRolePolicy", "iam:PermissionsBoundary", "arn:part:iam::acct:policy/bound@default"),
			false,
			"",
		},
		{"read its role", existingRole("iam:GetRolePolicy"), true, "AllowManageEdgeRole"},
		{"delete its role", existingRole("iam:DeleteRole"), true, "AllowManageEdgeRole"},
		{"change another role", call("iam:UpdateAssumeRolePolicy", "arn:part:iam::acct:role/devel-other.app-session"), false, ""},
		{
			"change an untagged role of the same name",
			existingRole("iam:PutRolePolicy", "iam:PermissionsBoundary", boundaryARN).without("aws:ResourceTag/installation"),
			false,
			"",
		},
		{"change the boundary of its role", existingRole("iam:PutRolePermissionsBoundary", "iam:PermissionsBoundary", boundaryARN), false, "DenyBoundaryChange"},
		{"remove the boundary of its role", existingRole("iam:DeleteRolePermissionsBoundary"), false, "DenyBoundaryChange"},
		{
			"rewrite the installation tag of its role",
			existingRole("iam:TagRole", "aws:RequestTag/installation", "acme-edge-other", "aws:TagKeys", []string{"installation"}),
			false,
			"DenyRetagInstallation",
		},
		{
			"rewrite the tag in another case",
			existingRole("iam:TagRole", "aws:RequestTag/Installation", "acme-edge-other", "aws:TagKeys", []string{"Installation"}),
			false,
			"",
		},
		{
			"untag its role",
			existingRole("iam:UntagRole", "aws:TagKeys", []string{"installation"}),
			false,
			"",
		}, // the retag Deny, which is on every action, also reads an untag
		{"untag another key of its role", existingRole("iam:UntagRole", "aws:TagKeys", []string{"component"}), false, ""},
		{"edit a boundary policy", call("iam:CreatePolicyVersion", "arn:part:iam::acct:policy/bound@tech-default"), false, "DenyBoundaryPolicyEdit"},
		{"set a default version of a boundary policy", call("iam:SetDefaultPolicyVersion", boundaryARN), false, "DenyBoundaryPolicyEdit"},
		{"create a policy", call("iam:CreatePolicy", "arn:part:iam::acct:policy/x"), false, ""},
		{"create a user", call("iam:CreateUser", "arn:part:iam::acct:user/x"), false, ""},

		// Pod Identity: the role it made, to the service, and the association calls.
		{"pass its role to Pod Identity", existingRole("iam:PassRole", "iam:PassedToService", "pods.eks.amazonaws.com"), true, "AllowPassEdgeRole"},
		{"pass its role to another service", existingRole("iam:PassRole", "iam:PassedToService", "lambda.amazonaws.com"), false, ""},
		{"pass its role with no service key in the request (IfExists)", existingRole("iam:PassRole"), true, "AllowPassEdgeRole"},
		{"pass another role", call("iam:PassRole", "arn:part:iam::acct:role/devel-other.app-session", "iam:PassedToService", "pods.eks.amazonaws.com"), false, ""},
		{
			"associate a pod identity",
			call("eks:CreatePodIdentityAssociation", "arn:part:eks:eu-central-1:acct:cluster/devel", "aws:PrincipalTag/cluster", "devel"),
			true,
			"AllowPodIdentityAssociations",
		},
		{
			"delete an association of its cluster",
			call("eks:DeletePodIdentityAssociation", "arn:part:eks:eu-central-1:acct:podidentityassociation/devel/a-1", "aws:PrincipalTag/cluster", "devel"),
			true,
			"AllowPodIdentityAssociations",
		},
		{
			"associate on another cluster",
			call("eks:CreatePodIdentityAssociation", "arn:part:eks:eu-central-1:acct:cluster/prod", "aws:PrincipalTag/cluster", "devel"),
			false,
			"",
		},
		{
			"associate on a cluster of another account",
			call("eks:CreatePodIdentityAssociation", "arn:part:eks:eu-central-1:other:cluster/devel", "aws:PrincipalTag/cluster", "devel"),
			false,
			"",
		},
		{"associate with no cluster tag", call("eks:CreatePodIdentityAssociation", "arn:part:eks:eu-central-1:acct:cluster/devel"), false, ""},
		// The stack creates associations untagged. A request that names tag keys is checked
		// against the cluster, and a cluster that carries a project (or cluster, component,
		// customer) tag is "already claimed": the claiming Denies refuse the request.
		{
			"associate untagged on a cluster that carries project and cluster tags",
			call(
				"eks:CreatePodIdentityAssociation",
				"arn:part:eks:eu-central-1:acct:cluster/devel",
				"aws:PrincipalTag/cluster",
				"devel",
				"aws:ResourceTag/project",
				"devel",
				"aws:ResourceTag/cluster",
				"devel",
			),
			true,
			"AllowPodIdentityAssociations",
		},
		{
			"associate WITH tags on a cluster that carries project and cluster tags",
			call(
				"eks:CreatePodIdentityAssociation",
				"arn:part:eks:eu-central-1:acct:cluster/devel",
				"aws:PrincipalTag/cluster",
				"devel",
				"aws:ResourceTag/project",
				"devel",
				"aws:ResourceTag/cluster",
				"devel",
				"aws:RequestTag/component",
				"session",
				"aws:TagKeys",
				[]string{"component"},
			),
			false,
			"DenyClaimProject",
		},
		{"tag a cluster", call("eks:TagResource", "arn:part:eks:eu-central-1:acct:cluster/devel", "aws:PrincipalTag/cluster", "devel"), false, ""},

		// The wrapping key: a P-384 key-agreement key, tagged at creation, aliased, never used.
		{"create the wrapping key", newKey(), true, "AllowCreateEdgeWrappingKey"},
		{"create a signing key", newKey("kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY"), false, ""},
		{"create the key with the lockout check bypassed", newKey("kms:BypassPolicyLockoutSafetyCheck", "true"), false, "DenyKeyLockoutBypass"},
		{"create the key with the bypass flag false", newKey("kms:BypassPolicyLockoutSafetyCheck", "false"), true, "AllowCreateEdgeWrappingKey"},
		{"create the key with no bypass flag", newKey(), true, "AllowCreateEdgeWrappingKey"},
		{"put a key policy with the lockout check bypassed", ownKey("kms:PutKeyPolicy", "kms:BypassPolicyLockoutSafetyCheck", "true"), false, "DenyKeyLockoutBypass"},
		{"put a key policy, no bypass flag (no Allow reaches it)", ownKey("kms:PutKeyPolicy"), false, ""},
		{"put a key policy, bypass flag false (no Allow reaches it)", ownKey("kms:PutKeyPolicy", "kms:BypassPolicyLockoutSafetyCheck", "false"), false, ""},
		{"create a symmetric key", newKey("kms:KeySpec", "SYMMETRIC_DEFAULT", "kms:KeyUsage", "ENCRYPT_DECRYPT"), false, ""},
		{"create an imported key", newKey("kms:KeyOrigin", "EXTERNAL"), false, ""},
		{"create a multi-Region key", newKey("kms:MultiRegion", "true"), false, ""},
		{"create a key with no origin in the request", newKey().without("kms:KeyOrigin"), false, ""},
		{"create an untagged key", newKey().without("aws:RequestTag/installation").without("aws:TagKeys"), false, ""},
		{"create a key of another shape", newKey("aws:RequestTag/installation", "acme"), false, ""},
		{
			"tag the key at creation",
			call("kms:TagResource", keyARN, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys),
			true,
			"AllowTagEdgeKeyAtCreate",
		},
		{
			"tag a key of another account",
			call("kms:TagResource", "arn:part:kms:eu-central-1:other:key/k1", "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys),
			false,
			"",
		},
		{
			"tag a key that has a project tag",
			call("kms:TagResource", keyARN, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "aws:ResourceTag/project", "x"),
			false,
			"DenyClaimProject",
		},
		{
			"tag a key that has a cluster tag",
			call("kms:TagResource", keyARN, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "aws:ResourceTag/cluster", "x"),
			false,
			"DenyClaimCluster",
		},
		{
			"tag a key that has a component tag",
			call("kms:TagResource", keyARN, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "aws:ResourceTag/component", "x"),
			false,
			"DenyClaimComponent",
		},
		{
			"tag a key that has a customer tag",
			call("kms:TagResource", keyARN, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "aws:ResourceTag/customer", "x"),
			false,
			"DenyClaimCustomer",
		},
		{
			"tag a role that has a project tag",
			existingRole(
				"iam:TagRole",
				"aws:RequestTag/installation",
				instAcme,
				"aws:TagKeys",
				fiveTagKeys,
				"aws:ResourceTag/project",
				"x",
			).without("aws:ResourceTag/installation"),
			false,
			"DenyClaimProject",
		},
		{
			"tag a table that has a project tag",
			call("dynamodb:TagResource", tableAcme, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "aws:ResourceTag/project", "x"),
			false,
			"DenyClaimProject",
		},
		{
			"tag a table that has a component tag",
			call("dynamodb:TagResource", tableAcme, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "aws:ResourceTag/component", "x"),
			false,
			"DenyClaimComponent",
		},
		{
			"tag an aliased key",
			call("kms:TagResource", keyARN, "aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys, "kms:ResourceAliases", "alias/custody/x"),
			false,
			"DenyTagAliasedKey",
		},
		{
			"rewrite the tag of a key",
			ownKey("kms:TagResource", "aws:RequestTag/installation", "acme-edge-other", "aws:TagKeys", []string{"installation"}),
			false,
			"DenyRetagInstallation",
		},
		{"change another tag of a key", ownKey("kms:TagResource", "aws:TagKeys", []string{"component"}), false, ""},
		{"untag a key", ownKey("kms:UntagResource", "aws:TagKeys", []string{"installation"}), false, ""},
		{
			"alias the wrapping key",
			call("kms:CreateAlias", "arn:part:kms:eu-central-1:acct:alias/acme/shop/edge/installation/wrapping"),
			true,
			"AllowEdgeWrappingAlias",
		},
		{"alias a tagged key", ownKey("kms:CreateAlias"), true, "AllowManageEdgeKey"},
		{"alias a tagged P-256 key", ownKey("kms:CreateAlias", "kms:KeySpec", "ECC_NIST_P256"), false, ""},
		{"alias an untagged key", call("kms:CreateAlias", keyARN), false, ""},
		{"alias a session key", call("kms:CreateAlias", "arn:part:kms:eu-central-1:acct:alias/acme/shop/edge/session/site/a"), false, ""},
		{"alias another purpose", call("kms:CreateAlias", "arn:part:kms:eu-central-1:acct:alias/shared/internal/x"), false, ""},
		{"describe its key", ownKey("kms:DescribeKey"), true, "AllowManageEdgeKey"},
		{"describe a P-256 key it did not make", ownKey("kms:DescribeKey", "kms:KeySpec", "ECC_NIST_P256"), false, ""},
		{"describe another key", call("kms:DescribeKey", keyARN), false, ""},
		{"disable its key", ownKey("kms:DisableKey"), true, "AllowManageEdgeKey"},
		{"schedule deletion in 30 days", ownKey("kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletionPendingWindowInDays", "30"), true, "AllowManageEdgeKey"},
		{
			"schedule deletion in a window of 90 days (at least 30)",
			ownKey("kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletionPendingWindowInDays", "90"),
			true,
			"AllowManageEdgeKey",
		},
		{"schedule deletion with no window in the request (KMS's default is 30)", ownKey("kms:ScheduleKeyDeletion"), true, "AllowManageEdgeKey"},
		{
			"schedule deletion of a P-256 key",
			ownKey("kms:ScheduleKeyDeletion", "kms:KeySpec", "ECC_NIST_P256", "kms:ScheduleKeyDeletionPendingWindowInDays", "30"),
			false,
			"",
		},
		{"schedule deletion in 7 days", ownKey("kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletionPendingWindowInDays", "7"), false, ""},
		{
			"schedule deletion of an untagged key",
			call("kms:ScheduleKeyDeletion", keyARN, "kms:KeySpec", "ECC_NIST_P384", "kms:ScheduleKeyDeletionPendingWindowInDays", "30"),
			false,
			"",
		},
		{"cancel a deletion", ownKey("kms:CancelKeyDeletion"), false, ""},
		{"sign", ownKey("kms:Sign"), false, ""},
		{"derive a secret", ownKey("kms:DeriveSharedSecret"), false, ""},
		{"decrypt", ownKey("kms:Decrypt"), false, ""},
		{"put a key policy", ownKey("kms:PutKeyPolicy"), false, ""},
		{"create a grant", ownKey("kms:CreateGrant"), false, ""},
		{"list aliases", call("kms:ListAliases", "*"), true, "AllowListAliases"},

		// The table: created tagged, named from its tag, settings only.
		{"create the table", newTable(), true, "AllowCreateEdgeTable"},
		{"create a table of another name", call("dynamodb:CreateTable", "arn:part:dynamodb:eu-central-1:acct:table/devel-acme-edge-other-session",
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys), false, ""},
		{"create an untagged table", newTable().without("aws:RequestTag/installation"), false, ""},
		{"update the time to live", call("dynamodb:UpdateTimeToLive", tableAcme, "aws:ResourceTag/installation", instAcme), true, "AllowManageEdgeTable"},
		{"delete the table", call("dynamodb:DeleteTable", tableAcme, "aws:ResourceTag/installation", instAcme), true, "AllowManageEdgeTable"},
		{"delete an untagged table", call("dynamodb:DeleteTable", tableAcme), false, ""},
		{"read an item", call("dynamodb:GetItem", tableAcme, "aws:ResourceTag/installation", instAcme), false, ""},
		{"write an item", call("dynamodb:PutItem", tableAcme, "aws:ResourceTag/installation", instAcme), false, ""},
		{"scan the table", call("dynamodb:Scan", tableAcme, "aws:ResourceTag/installation", instAcme), false, ""},
		{"rewrite the tag of a table", call("dynamodb:TagResource", tableAcme, "aws:ResourceTag/installation", instAcme,
			"aws:RequestTag/installation", "acme-edge-other", "aws:TagKeys", []string{"installation"}), false, "DenyRetagInstallation"},

		// Nothing else.
		{"tag a session", call("sts:TagSession", "*", "aws:TagKeys", []string{"installation"}), false, "DenySessionTagsOnProtectedKeys"},
		{
			"tag a session with the vendor",
			call("sts:TagSession", "*", "aws:TagKeys", []string{"vendor"}),
			false,
			"",
		}, // DenyOtherTagKeys reads it first, on any action
		{"tag a session with the cluster", call("sts:TagSession", "*", "aws:TagKeys", []string{"Cluster"}), false, ""},
		{"read a secret", call("secretsmanager:GetSecretValue", "*"), false, ""},
		{"write a bucket", call("s3:PutObject", "arn:part:s3:::b/k"), false, ""},
	})
}

func TestEdgeKeysRequests(t *testing.T) {
	doc := docs(t, edgeDeployersSpec())[keysName]

	vendor := func(r request) request { return r.with("aws:PrincipalTag/vendor", "acme") }
	newKey := func(extra ...any) request {
		return vendor(call("kms:CreateKey", "*", append([]any{
			"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys,
			"kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY", "kms:KeyOrigin", "AWS_KMS", "kms:MultiRegion", "false",
		}, extra...)...))
	}
	tagAtCreate := func(extra ...any) request {
		return vendor(call("kms:TagResource", keyARN, append([]any{"aws:RequestTag/installation", instAcme, "aws:TagKeys", fiveTagKeys}, extra...)...))
	}
	ownKey := func(action string, extra ...any) request {
		return vendor(call(action, keyARN, append([]any{"aws:ResourceTag/installation", instAcme, "kms:KeySpec", "ECC_NIST_P256"}, extra...)...))
	}
	alias := func(action, name string, extra ...any) request {
		return vendor(call(action, "arn:part:kms:eu-central-1:acct:alias/"+name, extra...))
	}

	runChecks(t, doc, []check{
		// The key-management cases of the vendor's statement.
		{"1 create a signing key", newKey(), true, "AllowCreateEdgeSigningKey"},
		{"2 create an imported key", newKey("kms:KeyOrigin", "EXTERNAL"), false, ""},
		{"2 create a multi-Region key", newKey("kms:MultiRegion", "true"), false, ""},
		{"2 create a key that bypasses the lockout check", newKey("kms:BypassPolicyLockoutSafetyCheck", "true"), false, "DenyKeyLockoutBypass"},
		{"2 create a key that does not", newKey("kms:BypassPolicyLockoutSafetyCheck", "false"), true, "AllowCreateEdgeSigningKey"},
		{"2 create a key-agreement key", newKey("kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "KEY_AGREEMENT"), false, ""},
		{"2 create a symmetric key", newKey("kms:KeySpec", "SYMMETRIC_DEFAULT", "kms:KeyUsage", "ENCRYPT_DECRYPT"), false, ""},
		{"2 create a P-256 encryption-usage key", newKey("kms:KeyUsage", "KEY_AGREEMENT"), false, ""},
		{"3 create with no installation tag", newKey().without("aws:RequestTag/installation").without("aws:TagKeys"), false, ""},
		{"4 create for another vendor", newKey("aws:RequestTag/installation", "other-edge-shop"), false, ""},
		{"4 create for a vendor that extends the name", newKey("aws:RequestTag/installation", "acme-corp-edge-shop"), false, ""},
		{"4 create with no customer", newKey("aws:RequestTag/installation", "acme-edge-"), false, ""},
		{"4 create over 32 characters", newKey("aws:RequestTag/installation", "acme-edge-"+strings.Repeat("c", 23)), false, ""},
		{"4 create at 32 characters", newKey("aws:RequestTag/installation", "acme-edge-"+strings.Repeat("c", 22)), true, "AllowCreateEdgeSigningKey"},
		{"5 create with a sixth tag key", newKey("aws:TagKeys", append([]string{"owner"}, fiveTagKeys...)), false, ""},
		{"5b create with the tag key in another case", newKey("aws:TagKeys", []string{"Installation", "customer"}), false, ""},
		{"6 tag at creation", tagAtCreate(), true, "AllowTagEdgeKeyAtCreate"},
		{
			"6b tag a key aliased outside the vendor's session aliases",
			tagAtCreate("kms:ResourceAliases", "alias/other/x/edge/session/y"),
			false,
			"DenyTagOrAliasOutsideSessionAliases",
		},
		{
			"6b tag a key aliased as the wrapping key",
			tagAtCreate("kms:ResourceAliases", "alias/acme/shop/edge/installation/wrapping"),
			false,
			"DenyTagOrAliasOutsideSessionAliases",
		},
		{
			"6b tag a key with a session alias and a foreign one",
			tagAtCreate("kms:ResourceAliases", []string{"alias/acme/shop/edge/session/s/a", "alias/custody/x"}),
			false,
			"DenyTagOrAliasOutsideSessionAliases",
		},
		// A key that already carries a project, cluster, component or customer tag is
		// claimed by something else: refused (the tag call of a create has no such tag).
		{"6d tag a key that has a project tag", tagAtCreate("aws:ResourceTag/project", "x"), false, "DenyClaimProject"},
		{"6d tag a key that has a cluster tag", tagAtCreate("aws:ResourceTag/cluster", "x"), false, "DenyClaimCluster"},
		{"6d tag a key that has a component tag", tagAtCreate("aws:ResourceTag/component", "x"), false, "DenyClaimComponent"},
		{"6d tag a key that has a customer tag", tagAtCreate("aws:ResourceTag/customer", "x"), false, "DenyClaimCustomer"},
		// The residual the boundary cannot close: an existing key with no alias and
		// no tag at all looks like a key just created. The account's rule that every
		// key is tagged at creation closes it; if this ever turns false, the document
		// got narrower and the notes in edgeKeys and in the reference must change.
		{"6c tag an untagged key with no alias and no tag (residual)", tagAtCreate(), true, "AllowTagEdgeKeyAtCreate"},
		{"7 tag another key of a tagged key", ownKey("kms:TagResource", "aws:TagKeys", []string{"component"}), false, ""},
		{
			"8 rewrite the tag",
			ownKey("kms:TagResource", "aws:RequestTag/installation", "acme-edge-other", "aws:TagKeys", []string{"installation"}),
			false,
			"DenyRetagInstallation",
		},
		{"8b rewrite the tag in another case", ownKey("kms:TagResource", "aws:TagKeys", []string{"Installation"}), false, "DenyRetagInstallation"},
		{"9 untag the installation", ownKey("kms:UntagResource", "aws:TagKeys", []string{"installation"}), false, "DenyUntagInstallation"},
		{"9b untag the installation in capitals", ownKey("kms:UntagResource", "aws:TagKeys", []string{"INSTALLATION"}), false, "DenyUntagInstallation"},
		{"9c untag another tag", ownKey("kms:UntagResource", "aws:TagKeys", []string{"component"}), false, ""},
		{"10 schedule deletion in 7 days", ownKey("kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletionPendingWindowInDays", "7"), false, ""},
		{
			"11 schedule deletion in 30 days",
			ownKey("kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletionPendingWindowInDays", "30"),
			true,
			"AllowRetireEdgeSigningKeys",
		},
		{
			"11 schedule deletion of another vendor's key",
			vendor(
				call(
					"kms:ScheduleKeyDeletion",
					keyARN,
					"aws:ResourceTag/installation",
					"other-edge-x",
					"kms:KeySpec",
					"ECC_NIST_P256",
					"kms:ScheduleKeyDeletionPendingWindowInDays",
					"30",
				),
			),
			false,
			"",
		},
		{
			"11 schedule deletion of an untagged key",
			vendor(call("kms:ScheduleKeyDeletion", keyARN, "kms:KeySpec", "ECC_NIST_P256", "kms:ScheduleKeyDeletionPendingWindowInDays", "30")),
			false,
			"",
		},
		{"12 alias a session key", alias("kms:CreateAlias", "acme/shop/edge/session/site/identity-header-a"), true, "AllowEdgeSessionAliases"},
		{
			"12 the alias statement reads no tag of the alias",
			alias("kms:CreateAlias", "acme/shop/edge/session/site/identity-header-a").with("aws:ResourceTag/installation", "x"),
			true,
			"AllowEdgeSessionAliases",
		},
		{"12 the key of an alias: tagged, P-256", ownKey("kms:CreateAlias"), true, "AllowAliasOnEdgeSigningKey"},
		{"12 the key of an alias: untagged", vendor(call("kms:CreateAlias", keyARN, "kms:KeySpec", "ECC_NIST_P256")), false, ""},
		{"12 the key of an alias: P-384", ownKey("kms:CreateAlias", "kms:KeySpec", "ECC_NIST_P384"), false, ""},
		{
			"12 the key of an alias: another vendor's",
			vendor(call("kms:UpdateAlias", keyARN, "aws:ResourceTag/installation", "other-edge-x", "kms:KeySpec", "ECC_NIST_P256")),
			false,
			"",
		},
		{"13 alias the wrapping key", alias("kms:CreateAlias", "acme/shop/edge/installation/wrapping"), false, ""},
		{"13 repoint the wrapping alias", alias("kms:UpdateAlias", "acme/shop/edge/installation/wrapping"), false, ""},
		{"13 delete the wrapping alias", alias("kms:DeleteAlias", "acme/shop/edge/installation/wrapping"), false, ""},
		{"13 alias in another vendor's space", alias("kms:CreateAlias", "other/shop/edge/session/site/a"), false, ""},
		{"14 disable a tagged key", ownKey("kms:DisableKey"), true, "AllowManageEdgeSigningKeys"},
		{"14 disable an untagged key", vendor(call("kms:DisableKey", keyARN, "kms:KeySpec", "ECC_NIST_P256")), false, ""},
		{"14 disable a P-384 key of the vendor's installation", ownKey("kms:DisableKey", "kms:KeySpec", "ECC_NIST_P384"), false, ""},
		{
			"14 schedule deletion of a P-384 key of the installation",
			ownKey("kms:ScheduleKeyDeletion", "kms:KeySpec", "ECC_NIST_P384", "kms:ScheduleKeyDeletionPendingWindowInDays", "30"),
			false,
			"",
		},
		{
			"15 alias a key that has a foreign alias",
			ownKey("kms:CreateAlias", "kms:ResourceAliases", "alias/custody/x"),
			false,
			"DenyTagOrAliasOutsideSessionAliases",
		},
		{
			"15 alias a key that has a session alias",
			ownKey("kms:CreateAlias", "kms:ResourceAliases", "alias/acme/shop/edge/session/s/a"),
			true,
			"AllowAliasOnEdgeSigningKey",
		},
		{
			"15b repoint a session alias onto a key that has a foreign alias",
			ownKey("kms:UpdateAlias", "kms:ResourceAliases", "alias/custody/x"),
			false,
			"DenyTagOrAliasOutsideSessionAliases",
		},
		{
			"15b repoint a session alias onto a key that has the wrapping alias",
			ownKey("kms:UpdateAlias", "kms:ResourceAliases", "alias/acme/shop/edge/installation/wrapping"),
			false,
			"DenyTagOrAliasOutsideSessionAliases",
		},
		{
			"15b repoint a session alias onto a key with a session alias",
			ownKey("kms:UpdateAlias", "kms:ResourceAliases", "alias/acme/shop/edge/session/s/a"),
			true,
			"AllowAliasOnEdgeSigningKey",
		},
		{"describe a tagged key", ownKey("kms:DescribeKey"), true, "AllowManageEdgeSigningKeys"},
		{
			"describe another vendor's key",
			vendor(call("kms:DescribeKey", keyARN, "aws:ResourceTag/installation", "other-edge-x", "kms:KeySpec", "ECC_NIST_P256")),
			false,
			"",
		},
		{"list aliases", call("kms:ListAliases", "*"), true, "AllowListAliases"},

		// Amendment: no cancelling a deletion; and no use of a key.
		{"cancel a deletion", ownKey("kms:CancelKeyDeletion"), false, "DenyCancelKeyDeletion"},
		{"sign", ownKey("kms:Sign"), false, ""},
		{"get the public key", ownKey("kms:GetPublicKey"), false, ""},
		{"create a grant", ownKey("kms:CreateGrant"), false, ""},
		{"put a key policy", ownKey("kms:PutKeyPolicy"), false, ""},

		// The vendor tag: the principal has a clean one, or nothing is allowed.
		{"no vendor tag", newKey().without("aws:PrincipalTag/vendor"), false, ""},
		{"empty vendor tag", newKey().with("aws:PrincipalTag/vendor", ""), false, ""},
		{"vendor tag of a vendor that ends in -edge", newKey().with("aws:PrincipalTag/vendor", "acme-edge"), false, ""},
		{"vendor tag that names an installation", newKey().with("aws:PrincipalTag/vendor", "acme-edge-shop"), false, ""},
		{"vendor tag with a slash", newKey().with("aws:PrincipalTag/vendor", "acme/x"), false, ""},
		{
			"a second vendor with its own tag",
			newKey("aws:RequestTag/installation", "other-edge-shop").with("aws:PrincipalTag/vendor", "other"),
			true,
			"AllowCreateEdgeSigningKey",
		},
		{"a second vendor creating for the first", newKey().with("aws:PrincipalTag/vendor", "other"), false, ""},

		// Nothing else.
		{"any IAM action", vendor(call("iam:CreateRole", roleAcme)), false, "DenyIAM"},
		{"tag a session", vendor(call("sts:TagSession", "*", "aws:TagKeys", []string{"vendor"})), false, "DenySessionTagsOnProtectedKeys"},
		{"create a table", vendor(call("dynamodb:CreateTable", tableAcme)), false, ""},
		{"create an object", vendor(call("s3:PutObject", "arn:part:s3:::b/k")), false, ""},
	})
}

// The two documents state what they refuse. The tests above drive them; these
// read the Denies' shape, so a rewrite that keeps the cases but drops a
// guard's wording is noticed.
func TestEdgeDeployerDeniesAreTheSheetsText(t *testing.T) {
	ds := docs(t, edgeDeployersSpec())

	for _, name := range []string{deployerName, keysName} {
		st := statements(t, ds[name])

		re := st["DenyRetagInstallation"]
		if re.Effect != "Deny" || len(re.Condition) != 2 ||
			re.Condition["Null"]["aws:ResourceTag/installation"] != "false" ||
			asList(re.Condition["ForAnyValue:StringEqualsIgnoreCase"]["aws:TagKeys"])[0] != "installation" {
			t.Errorf("%s: DenyRetagInstallation is %+v", name, re)
		}

		un := st["DenyUntagInstallation"]
		if un.Effect != "Deny" || len(un.Condition) != 1 ||
			asList(un.Condition["ForAnyValue:StringEqualsIgnoreCase"]["aws:TagKeys"])[0] != "installation" {
			t.Errorf("%s: DenyUntagInstallation is %+v", name, un)
		}

		// The Allows compare tag keys case-sensitively.
		for sid, s := range st {
			if s.Effect != "Allow" {
				continue
			}

			if _, ok := s.Condition["ForAllValues:StringEqualsIgnoreCase"]; ok {
				t.Errorf("%s: %s compares tag keys without regard to case", name, sid)
			}

			if _, ok := s.Condition["ForAnyValue:StringEqualsIgnoreCase"]; ok {
				t.Errorf("%s: %s compares tag keys without regard to case", name, sid)
			}
		}
	}

	// No Allow in either document reaches use of a key, an item of a table, a
	// grant, a key policy or a cancelled deletion.
	for _, name := range []string{deployerName, keysName} {
		for _, a := range actionsOfEffect(t, ds[name], "Allow") {
			for _, bad := range []string{
				"Sign", "Decrypt", "Encrypt", "DeriveSharedSecret", "GetPublicKey", "Grant", "PutKeyPolicy",
				"CancelKeyDeletion", "Item", "Scan", "Query", "s3:", "secretsmanager:", "ssm:",
			} {
				if strings.Contains(a, bad) {
					t.Errorf("%s allows %s", name, a)
				}
			}
		}
	}

	// ScheduleKeyDeletion is allowed only with the 30 day window.
	for _, name := range []string{deployerName, keysName} {
		for sid, s := range statements(t, ds[name]) {
			w := s.Condition["NumericGreaterThanEquals"]["kms:ScheduleKeyDeletionPendingWindowInDays"]
			if w == nil {
				w = s.Condition["NumericGreaterThanEqualsIfExists"]["kms:ScheduleKeyDeletionPendingWindowInDays"]
			}

			if s.Effect == "Allow" && slices.Contains(asList(s.Action), "kms:ScheduleKeyDeletion") && w != "30" {
				t.Errorf("%s: %s does not require the 30 day window: %v", name, sid, s.Condition)
			}
		}
	}
}

// A create with tags is authorized as a tag request on the new resource. The
// Denies that refuse tagging a resource that already carries a project, cluster,
// component, customer or installation tag read the resource's existing tags, and
// a resource being created has none: CreateKey and its implied TagResource, and
// CreateTable and its, still pass with those Denies in the document.
func TestEdgeDeployersCreateWithTagsPassesTheClaimingDenies(t *testing.T) {
	ds := docs(t, edgeDeployersSpec())
	tags := []string{"installation", "cluster", "project"}

	runChecks(t, ds[keysName], []check{
		{"create a signing key with installation, project and cluster", call("kms:CreateKey", "*",
			"aws:PrincipalTag/vendor", "acme", "aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme,
			"aws:RequestTag/cluster", "devel", "aws:TagKeys", tags, "kms:KeySpec", "ECC_NIST_P256", "kms:KeyUsage", "SIGN_VERIFY",
			"kms:KeyOrigin", "AWS_KMS", "kms:MultiRegion", "false"), true, "AllowCreateEdgeSigningKey"},
		{"the implied tag request of that create", call("kms:TagResource", keyARN,
			"aws:PrincipalTag/vendor", "acme", "aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme,
			"aws:RequestTag/cluster", "devel", "aws:TagKeys", tags), true, "AllowTagEdgeKeyAtCreate"},
	})

	runChecks(t, ds[deployerName], []check{
		{"create the wrapping key with installation, project and cluster", call("kms:CreateKey", "*",
			"aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme, "aws:RequestTag/cluster", "devel",
			"aws:TagKeys", tags, "kms:KeySpec", "ECC_NIST_P384", "kms:KeyUsage", "KEY_AGREEMENT",
			"kms:KeyOrigin", "AWS_KMS", "kms:MultiRegion", "false"), true, "AllowCreateEdgeWrappingKey"},
		{"the implied tag request of that create", call("kms:TagResource", keyARN,
			"aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme, "aws:RequestTag/cluster", "devel",
			"aws:TagKeys", tags), true, "AllowTagEdgeKeyAtCreate"},
		{"create the table with tags", call("dynamodb:CreateTable", tableAcme,
			"aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme, "aws:RequestTag/cluster", "devel",
			"aws:TagKeys", tags), true, "AllowCreateEdgeTable"},
		{"create the role with tags", call("iam:CreateRole", roleAcme,
			"aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme, "aws:RequestTag/cluster", "devel",
			"aws:TagKeys", tags, "iam:PermissionsBoundary", boundaryARN), true, "AllowCreateEdgeRole"},
		{"the implied tag request of that create", call("iam:TagRole", roleAcme,
			"aws:RequestTag/installation", instAcme, "aws:RequestTag/project", instAcme, "aws:RequestTag/cluster", "devel",
			"aws:TagKeys", tags), true, "AllowTagEdgeRoleAtCreate"},
	})
}

// The estate names its boundaries "pb@..." under no path (the tests' prefix is
// "bound@"; only the prefix differs): the delegate the deployer pins, and the
// prefix its policy-edit Deny covers, are ARNs of exactly that shape, with the
// partition "aws". The deployer fits with room to spare under those names.
func TestEdgeDeployersWithTheEstateNames(t *testing.T) {
	s := edgeDeployersSpec()
	s.Partition = "p"
	d := strings.ReplaceAll(docs(t, s)[deployerName], "bound@", "pb@")

	for _, want := range []string{
		`"iam:PermissionsBoundary":"arn:p:iam::*:policy/pb@tech-edge-installation"`,
		`"Resource":["arn:p:iam::*:policy/pb@*"]`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("deployer document lacks %s", want)
		}
	}

	if n := len(d); n > maxPolicyChars-30 {
		t.Errorf("deployer is %d characters, want 30 or more to spare of IAM's %d", n, maxPolicyChars)
	}
}
