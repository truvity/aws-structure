package boundary_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/truvity/aws-structure/pkg/boundary"
)

// The protected roles (boundary.ProtectedRolePatterns): the boundaries that may
// write IAM and are not admin boundaries deny changing and passing them.

const (
	sidChangeProtected = "DenyChangeProtectedRoles"
	sidPassProtected   = "DenyPassProtectedRoles"
	sidBoundaryEdit    = "DenyBoundaryPolicyEdit"
	sidChangePolicies  = "DenyChangeProtectedPolicies"
)

// roleChangeActions are the actions DenyChangeProtectedRoles denies.
var roleChangeActions = []string{
	"iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
	"iam:DeleteRolePolicy", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
	"iam:UpdateRole", "iam:UpdateRoleDescription", "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
	// A pattern may name a role that does not exist yet: pre-creating it is a change.
	"iam:CreateRole",
}

// policyChangeActions are the actions DenyChangeProtectedPolicies denies.
var policyChangeActions = []string{
	"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy",
	"iam:CreatePolicy", "iam:TagPolicy", "iam:UntagPolicy",
}

// protectedPolicyExtras are the customer-managed policies an estate protects,
// by neutral example names.
var protectedPolicyExtras = []string{"pipeline-deployer-*-secrets-*", "secret-reader-*-policy-*"}

// protectedExtras are the roles an estate protects beside the built-in ones:
// the deployer and broker roles of its own pipelines, by neutral example names.
var protectedExtras = []string{"pipeline-deployer-*", "broker-*"}

// protectedSpec is both generations, in a form: an OrgAdmin mode and the
// transition or final names of project roles, with two protected roles of the
// estate.
func protectedSpec(mode boundary.OrgAdminMode, legacyNames bool) boundary.Spec {
	s := bothSpec()
	s.OrgAdmin = mode
	s.LegacyProjectNames = legacyNames
	s.ProtectedRoles = slices.Clone(protectedExtras)
	s.ProtectedPolicies = slices.Clone(protectedPolicyExtras)

	return s
}

type protectedForms struct {
	mode        boundary.OrgAdminMode
	legacyNames bool
}

func allProtectedForms() map[string]protectedForms {
	out := map[string]protectedForms{}

	for _, mode := range []boundary.OrgAdminMode{boundary.OrgAdminOff, boundary.OrgAdminMember, boundary.OrgAdminManagement} {
		for _, legacy := range []bool{false, true} {
			name := string(mode)
			if name == "" {
				name = "off"
			}

			if legacy {
				name += "-legacy-names"
			}

			out[name] = protectedForms{mode, legacy}
		}
	}

	return out
}

// protectedSamples are role ARNs that each protected pattern matches, in the
// example account: the pattern with every "*" filled in, and the SSO role of an
// admin permission set as Identity Center names it.
func protectedSamples(s boundary.Spec) []string {
	out := []string{
		"arn:part:iam::acct:role/aws-reserved/sso.amazonaws.com/eu-central-1/AWSReservedSSO_role-admin_0123456789abcdef",
		"arn:part:iam::acct:role/OrganizationAccountAccessRole",
	}

	for _, p := range s.ProtectedRolePatterns() {
		p = strings.Replace(p, "iam::*:", "iam::acct:", 1)
		out = append(out, strings.ReplaceAll(p, "*", "x"))
	}

	return slices.Compact(out)
}

// allowedBoundaryARN is the first boundary the document of name may attach.
func allowedBoundaryARN(s boundary.Spec, name string) string {
	return strings.Replace(s.DelegateARNs(name)[0], "iam::*:", "iam::acct:", 1)
}

func TestProtectedRolePatterns(t *testing.T) {
	builtin := boundary.BuiltinProtectedRolePatterns("part")

	for _, want := range []string{
		"arn:part:iam::*:role/aws-reserved/*",
		"arn:part:iam::*:role/OrganizationAccountAccessRole",
		"arn:part:iam::*:role/AWSControlTowerExecution",
		"arn:part:iam::*:role/aws-controltower-*",
		"arn:part:iam::*:role/AWSCloudFormationStackSetExecutionRole",
		"arn:part:iam::*:role/stacksets-exec-*",
		"arn:part:iam::*:role/*breakglass*",
		"arn:part:iam::*:role/*break-glass*",
	} {
		if !slices.Contains(builtin, want) {
			t.Errorf("the built-in protected list lacks %s: %v", want, builtin)
		}
	}

	if len(builtin) != 8 {
		t.Errorf("the built-in list has %d entries: %v", len(builtin), builtin)
	}

	if other := boundary.BuiltinProtectedRolePatterns("other"); len(other) != len(builtin) || strings.Contains(strings.Join(other, ""), "part") {
		t.Errorf("the partition is not the argument: %v", other)
	}

	// Without ProtectedRoles a Spec protects the built-ins alone.
	s := currentSpec()
	if got := s.ProtectedRolePatterns(); !slices.Equal(got, builtin) {
		t.Errorf("a Spec with no ProtectedRoles protects %v, want the built-ins", got)
	}

	// With them it protects the built-ins, then the estate's roles, in its partition.
	s.ProtectedRoles = []string{"pipeline-deployer-*", "broker-*", "ops/admin-*"}

	want := append(slices.Clone(builtin),
		"arn:part:iam::*:role/pipeline-deployer-*", "arn:part:iam::*:role/broker-*", "arn:part:iam::*:role/ops/admin-*")
	if got := s.ProtectedRolePatterns(); !slices.Equal(got, want) {
		t.Errorf("a Spec with ProtectedRoles protects\n%v\nwant\n%v", got, want)
	}

	// The list is a copy: a caller cannot change what the documents deny.
	got := s.ProtectedRolePatterns()
	got[0] = "arn:part:iam::*:role/changed"

	if s.ProtectedRolePatterns()[0] == "arn:part:iam::*:role/changed" || boundary.BuiltinProtectedRolePatterns("part")[0] == got[0] {
		t.Error("the list is shared with the caller")
	}

	if s.ProtectedRoles[0] != "pipeline-deployer-*" {
		t.Error("the Spec's own list was changed")
	}
}

// ProtectedRoles is checked: an entry that would protect every role, or that is
// not a role path and name, is refused with the entry named.
func TestProtectedRolesAreValidated(t *testing.T) {
	ok := func(roles ...string) error {
		s := currentSpec()
		s.ProtectedRoles = roles

		return s.Validate()
	}

	for _, good := range [][]string{
		nil, {}, {"pipeline-deployer-*"}, {"broker-*", "*-broker"}, {"ops/admin-*"}, {"a.b+c=d,e@f_g-h"}, {"*mid*"}, {"ops/*"},
	} {
		if err := ok(good...); err != nil {
			t.Errorf("%v refused: %v", good, err)
		}
	}

	for name, c := range map[string]struct {
		roles []string
		want  string
	}{
		"empty":            {[]string{""}, "ProtectedRoles[0] is empty"},
		"every role":       {[]string{"*"}, "names every role"},
		"every role, path": {[]string{"pipeline-deployer-*", "*/*"}, `ProtectedRoles[1] "*/*" names every role`},
		"stars":            {[]string{"**"}, "names every role"},
		"an ARN":           {[]string{"arn:part:iam::*:role/x-*"}, "not a role path and name"},
		"white space":      {[]string{"a b"}, "not a role path and name"},
		"a tab":            {[]string{"a\tb"}, "not a role path and name"},
		"a question mark":  {[]string{"x?"}, "not a role path and name"},
		"a built-in":       {[]string{"broker-x", "OrganizationAccountAccessRole"}, "repeats a built-in"},
		"a built-in glob":  {[]string{"aws-reserved/*"}, "repeats a built-in"},
		"a repeat":         {[]string{"broker-*", "broker-*"}, `ProtectedRoles[1] "broker-*" repeats`},
	} {
		err := ok(c.roles...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}

	// Policies refuses it too: no document is rendered from a bad list.
	s := currentSpec()
	s.ProtectedRoles = []string{"*"}

	if _, err := boundary.Policies(s); err == nil {
		t.Error("Policies rendered a Spec whose ProtectedRoles is \"*\"")
	}
}

// bothSpecWith is both generations with the given protected roles of the estate.
func bothSpecWith(extras []string) boundary.Spec {
	s := bothSpec()
	s.ProtectedRoles = extras

	return s
}

// Each entry of ProtectedRoles is in the three documents, beside the built-ins,
// and the documents stay within IAM's limit with several.
func TestProtectedRolesOfTheSpecAreInTheDocuments(t *testing.T) {
	for _, extras := range [][]string{nil, {"pipeline-deployer-*"}, {"pipeline-deployer-*", "broker-*", "ops/admin-*"}} {
		s := currentSpec()
		s.ProtectedRoles = extras

		want := s.ProtectedRolePatterns()
		if len(want) != 8+len(extras) {
			t.Fatalf("%d patterns for %d extras", len(want), len(extras))
		}

		doc := docs(t, s)["bound@role-deployer"]
		for _, sid := range []string{sidChangeProtected, sidPassProtected} {
			if got := asList(statements(t, doc)[sid].Resource); !slices.Equal(got, want) {
				t.Errorf("%d extras: %s protects %v, want %v", len(extras), sid, got, want)
			}
		}

		if n := len(doc); n > maxPolicyChars {
			t.Errorf("%d extras: the role deployer is %d characters", len(extras), n)
		}

		for _, name := range []string{"bound@role-deployer", "bound@deploy", "bound@tech-iam", "bound@tech-capa"} {
			t.Logf("%d extras: %-20s %d characters", len(extras), name, len(docs(t, bothSpecWith(extras))[name]))
		}
	}
}

// ctxOf is the context of a call in the example account under a boundary.
func ctxOf(boundaryARN string) []any {
	return []any{
		"iam:PermissionsBoundary", boundaryARN,
		"aws:RequestTag/project", "acme", "aws:RequestTag/cluster", "devel",
	}
}

// A form's decisions on the protected roles. by is the Sid that denies.
type protectedForm struct {
	doc string
	// boundary is the document's allowed boundary; empty where it allows none.
	boundary string
	// changeBy, passBy, policyBy and createBy are the statements that decide the
	// four groups: changing a protected role, passing it, editing a boundary
	// policy and creating a role under a boundary that is not allowed.
	changeBy, passBy, policyBy, createBy string
}

func protectedFormsOf() []protectedForm {
	return []protectedForm{
		{
			doc: "bound@role-deployer", boundary: "bound@role-deployer",
			changeBy: sidChangeProtected, passBy: sidPassProtected, policyBy: sidBoundaryEdit,
			createBy: "DenyCreateOrChangeWithoutAllowedBoundary",
		},
		{
			doc: "bound@deploy", boundary: "bound@deploy",
			changeBy: sidChangeProtected, passBy: sidPassProtected, policyBy: sidBoundaryEdit,
			createBy: "DenyCreateOrChangeWithoutAllowedBoundary",
		},
		{
			doc: "bound@tech-iam", boundary: "bound@tech-iam",
			changeBy: sidChangeProtected, passBy: sidPassProtected, policyBy: sidBoundaryEdit,
			createBy: "DenyCreateWithoutAllowedBoundary",
		},
		{
			doc:      "bound@tech-capa",
			changeBy: "DenyIAMWriteExceptAllowed", passBy: sidPassProtected, policyBy: "DenyIAMWriteExceptAllowed",
			createBy: "DenyIAMWriteExceptAllowed",
		},
		{
			doc:      "bound@tech-node",
			changeBy: "DenyIAMWriteExceptAutoMode", passBy: "DenyPassRoleExceptNodeRoles", policyBy: "DenyIAMWriteExceptAutoMode",
			createBy: "DenyIAMWriteExceptAutoMode",
		},
	}
}

// The role deployer, the legacy deploy boundary, the legacy ACK IAM factory,
// CAPA and the EKS Auto Mode node cannot change a protected role, cannot pass
// one, cannot edit a boundary policy and cannot create a role outside the
// boundaries they delegate, in every form of the documents.
func TestProtectedRolesAreDeniedToTheNonAdminProvisioners(t *testing.T) {
	for form, f := range allProtectedForms() {
		s := protectedSpec(f.mode, f.legacyNames)
		all := docs(t, s)

		for _, pf := range protectedFormsOf() {
			doc, ok := all[pf.doc]
			if !ok {
				t.Fatalf("%s: no document %s", form, pf.doc)
			}

			// ctx is the most favourable context: the allowed boundary and the tags.
			var ctx []any
			if pf.boundary != "" {
				ctx = ctxOf(allowedBoundaryARN(s, pf.boundary))
			}

			for _, role := range protectedSamples(s) {
				for _, a := range roleChangeActions {
					by := pf.changeBy
					// NoBoundaryDelete, earlier in the document, denies it first.
					if a == "iam:DeleteRolePermissionsBoundary" && by == sidChangeProtected {
						by = "NoBoundaryDelete"
					}
					// The final form's name rule, earlier in the role deployer's document, denies a role outside the
					// project names first (a NotResource statement).
					if a == "iam:CreateRole" && pf.doc == "bound@role-deployer" && !f.legacyNames {
						by = "DenyCreateRoleOutsideProjectName"
					}

					runChecks(t, doc, []check{{
						name: form + " " + pf.doc + " " + a + " " + role, req: call(a, role, ctx...), by: by,
					}})
				}

				runChecks(t, doc, []check{{
					name: form + " " + pf.doc + " PassRole " + role, req: call("iam:PassRole", role, ctx...), by: pf.passBy,
				}})
			}

			// The boundary policies, the tech class among them, cannot be edited.
			for _, e := range s.Hierarchy {
				policyARN := "arn:part:iam::acct:policy/" + e.Name

				for _, a := range []string{
					"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy",
				} {
					runChecks(t, doc, []check{{
						name: form + " " + pf.doc + " " + a + " " + e.Name, req: call(a, policyARN, ctx...), by: pf.policyBy,
					}})
				}
			}

			// A role without the allowed boundary, or under another one.
			newRole := "arn:part:iam::acct:role/devel-acme.app"
			for name, req := range map[string]request{
				"no boundary": call("iam:CreateRole", newRole, "aws:RequestTag/project", "acme", "aws:RequestTag/cluster", "devel"),
				"other boundary": call("iam:CreateRole", newRole, append(ctxOf("arn:part:iam::acct:policy/bound@admin"),
					"aws:RequestTag/x", "y")...),
			} {
				runChecks(t, doc, []check{{name: form + " " + pf.doc + " CreateRole, " + name, req: req, by: pf.createBy}})
			}
		}
	}
}

// Ordinary work still passes: the deployers write the roles they make and pass
// roles that are not protected; CAPA passes roles; a node reads.
func TestProtectedRolesLeaveOrdinaryWorkAlone(t *testing.T) {
	const (
		project = "arn:part:iam::acct:role/devel-acme.app"
		node    = "arn:part:iam::acct:role/devel-nodes"
	)

	for form, f := range allProtectedForms() {
		s := protectedSpec(f.mode, f.legacyNames)
		all := docs(t, s)

		for _, name := range []string{"bound@role-deployer", "bound@deploy", "bound@tech-iam"} {
			ctx := ctxOf(allowedBoundaryARN(s, name))

			runChecks(t, all[name], []check{
				{name: form + " " + name + " PutRolePolicy on a project role", req: call("iam:PutRolePolicy", project, ctx...), allow: true},
				{name: form + " " + name + " UpdateAssumeRolePolicy on a project role", req: call("iam:UpdateAssumeRolePolicy", project, ctx...), allow: true},
				{name: form + " " + name + " PassRole of a project role", req: call("iam:PassRole", project, ctx...), allow: true},
				{
					name: form + " " + name + " CreateRole under the allowed boundary",
					req:  call("iam:CreateRole", project, ctx...), allow: true,
				},
				{
					name: form + " " + name + " CreateRole of an ordinary name the final form's name rule allows",
					req:  call("iam:CreateRole", "arn:part:iam::acct:role/devel-acme.worker", ctx...), allow: true,
				},
			})
		}

		runChecks(t, all["bound@tech-capa"], []check{
			{name: form + " capa PassRole of a node role", req: call("iam:PassRole", node), allow: true},
			{name: form + " capa CreateServiceLinkedRole", req: call("iam:CreateServiceLinkedRole", "arn:part:iam::acct:role/aws-service-role/x/y"), allow: true},
			{name: form + " capa reads a role", req: call("iam:GetRole", node), allow: true},
			{name: form + " capa PutRolePolicy stays denied", req: call("iam:PutRolePolicy", node), by: "DenyIAMWriteExceptAllowed"},
		})

		// Two roles wear the EKS Auto Mode boundary: the node role and the cluster role, which launches the nodes. It passes a node
		// role to EC2 and makes the node's instance profile; a boundary that denies either stops every cluster from launching a node.
		autoNode := "arn:part:iam::acct:role/devel-eks-auto-node"
		profile := "arn:part:iam::acct:instance-profile/eks-eu-central-1-devel-0123456789"
		toEC2 := []any{"iam:PassedToService", "ec2.amazonaws.com"}
		runChecks(t, all["bound@tech-node"], []check{
			{name: form + " node reads a role", req: call("iam:GetRole", node), allow: true},
			{name: form + " node runs instances", req: call("ec2:RunInstances", "*"), allow: true},
			{name: form + " cluster role passes a node role to EC2", req: call("iam:PassRole", autoNode, toEC2...), allow: true},
			{name: form + " cluster role makes the node's instance profile", req: call("iam:CreateInstanceProfile", profile), allow: true},
			{name: form + " cluster role tags the node's instance profile", req: call("iam:TagInstanceProfile", profile), allow: true},
			{name: form + " cluster role adds the node role to the profile", req: call("iam:AddRoleToInstanceProfile", profile), allow: true},
			{name: form + " cluster role removes the node role from the profile", req: call("iam:RemoveRoleFromInstanceProfile", profile), allow: true},
			{name: form + " cluster role deletes the node's instance profile", req: call("iam:DeleteInstanceProfile", profile), allow: true},
			{
				name: form + " CreateServiceLinkedRole for EC2 Spot", allow: true,
				req: call("iam:CreateServiceLinkedRole", "arn:part:iam::acct:role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot",
					"iam:AWSServiceName", "spot.amazonaws.com"),
			},
			{
				name: form + " CreateServiceLinkedRole for Elastic Load Balancing", allow: true,
				req: call("iam:CreateServiceLinkedRole", "arn:part:iam::acct:role/aws-service-role/x/y",
					"iam:AWSServiceName", "elasticloadbalancing.amazonaws.com"),
			},
			{
				name: form + " CreateServiceLinkedRole for another service", by: "DenyServiceLinkedRoleExceptAutoMode",
				req: call("iam:CreateServiceLinkedRole", "arn:part:iam::acct:role/aws-service-role/x/y", "iam:AWSServiceName", "autoscaling.amazonaws.com"),
			},
			{
				name: form + " PassRole of a node role to another service", by: "DenyPassRoleExceptToEC2",
				req: call("iam:PassRole", autoNode, "iam:PassedToService", "eks.amazonaws.com"),
			},
			{name: form + " PassRole of another role to EC2", req: call("iam:PassRole", node, toEC2...), by: "DenyPassRoleExceptNodeRoles"},
			{
				name: form + " an instance profile outside Auto Mode's", by: "DenyInstanceProfileWriteOutsideAutoMode",
				req: call("iam:CreateInstanceProfile", "arn:part:iam::acct:instance-profile/other"),
			},
			{name: form + " node PutRolePolicy", req: call("iam:PutRolePolicy", autoNode), by: "DenyIAMWriteExceptAutoMode"},
			{name: form + " node CreateRole", req: call("iam:CreateRole", autoNode), by: "DenyIAMWriteExceptAutoMode"},
			{name: form + " node UpdateAssumeRolePolicy", req: call("iam:UpdateAssumeRolePolicy", autoNode), by: "DenyIAMWriteExceptAutoMode"},
		})

		// The account-level IAM writes have no resource type: IAM evaluates them on "*", which an ARN-scoped statement does not
		// reach. The boundary denies them by name, as v0.46.0's DenyAllIAMWrite did.
		for _, a := range []string{
			"iam:CreateAccountAlias", "iam:DeleteAccountAlias", "iam:UpdateAccountPasswordPolicy", "iam:DeleteAccountPasswordPolicy",
			"iam:SetSecurityTokenServicePreferences", "iam:GenerateCredentialReport",
		} {
			runChecks(t, all["bound@tech-node"], []check{{name: form + " node " + a + " on *", req: call(a, "*"), by: "DenyAccountLevelIAMWrite"}})
		}
	}
}

// onlyTheProvisionersCarryTheDenies: the statements are in exactly the forms
// that need them, and the admin forms and every allow-list form are as they were.
func TestProtectedRoleStatementsAreInTheProvisionersOnly(t *testing.T) {
	changeIn := []string{"bound@role-deployer", "bound@deploy", "bound@tech-iam"}
	passIn := append([]string{"bound@tech-capa"}, changeIn...)

	for form, f := range allProtectedForms() {
		for name, doc := range docs(t, protectedSpec(f.mode, f.legacyNames)) {
			sts := statements(t, doc)

			if _, ok := sts[sidChangeProtected]; ok != slices.Contains(changeIn, name) {
				t.Errorf("%s %s: %s present = %v", form, name, sidChangeProtected, ok)
			}

			if _, ok := sts[sidPassProtected]; ok != slices.Contains(passIn, name) {
				t.Errorf("%s %s: %s present = %v", form, name, sidPassProtected, ok)
			}

			// protectedSpec lists protected policies: the three forms carry the statement.
			if _, ok := sts[sidChangePolicies]; ok != slices.Contains(changeIn, name) {
				t.Errorf("%s %s: %s present = %v", form, name, sidChangePolicies, ok)
			}
		}
	}
}

// The change statement denies exactly the actions that change a role, and
// CreateRole is among them: a pattern may name a role that does not exist yet.
func TestProtectedRoleChangeActions(t *testing.T) {
	doc := docs(t, protectedSpec(boundary.OrgAdminOff, false))["bound@role-deployer"]
	got := asList(statements(t, doc)[sidChangeProtected].Action)

	want := slices.Clone(roleChangeActions)
	slices.Sort(want)
	slices.Sort(got)

	if !slices.Equal(got, want) {
		t.Errorf("DenyChangeProtectedRoles denies\n%v\nwant\n%v", got, want)
	}

	s := protectedSpec(boundary.OrgAdminOff, false)

	if res := asList(statements(t, doc)[sidChangeProtected].Resource); !slices.Equal(res, s.ProtectedRolePatterns()) {
		t.Errorf("DenyChangeProtectedRoles protects %v", res)
	}

	if res := asList(statements(t, doc)[sidPassProtected].Resource); !slices.Equal(res, s.ProtectedRolePatterns()) {
		t.Errorf("DenyPassProtectedRoles protects %v", res)
	}
}

// unprotectedSpec carries every boundary shape that is not an admin boundary
// and was not changed: the allow lists, the defaults and the extras.
func unprotectedSpec(t *testing.T) boundary.Spec {
	t.Helper()

	s := edgeDeployersSpec()
	s.ClassPrefix = "bound@tech-"
	s.Names.Admin, s.Names.Deploy, s.Names.Viewer, s.Names.Project, s.Names.Audit = "", "", "", "", ""
	s.Names.ACKIAM, s.Names.CAPA = "", ""
	s.Extra = []boundary.Extra{leafExtra(t)}
	s.ProtectedRoles = slices.Clone(protectedExtras)

	return s
}

// A boundary that allows only a list of actions never allows a protected role:
// every protected role is denied (implicitly) to the ACK controllers, the
// project and employee builders, the workload, the default and auditor roles,
// the edge roles and a runners Extra, whatever the context. A later widening of
// one of them fails here.
func TestAllowListBoundariesNeverAllowAProtectedRole(t *testing.T) {
	s := unprotectedSpec(t)
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}

	skip := map[string]bool{
		"bound@role-admin": true, "bound@role-deployer": true, "bound@tech-node": true,
	}

	// The most favourable context for every allow list: the tags the controllers
	// and builders require, the boundaries they delegate, the service a role is
	// passed to.
	ctx := []any{
		"iam:PermissionsBoundary", "arn:part:iam::acct:policy/bound@tech-project-workload",
		"aws:RequestTag/services.k8s.aws/namespace", "db-system",
		"aws:ResourceTag/services.k8s.aws/namespace", "db-system",
		"aws:RequestTag/project", "acme", "aws:RequestTag/cluster", "devel",
		"aws:ResourceTag/project", "acme", "aws:ResourceTag/cluster", "devel",
		"aws:PrincipalTag/project", "acme", "aws:PrincipalTag/cluster", "devel",
		"iam:PassedToService", "pods.eks.amazonaws.com",
	}

	// Assuming a role is the trust policy's to decide, not the boundary's (the
	// default and auditor boundaries allow every non-IAM action).
	actions := append(slices.Clone(roleChangeActions), "iam:CreateRole", "iam:PassRole")

	n := 0

	for name, doc := range docs(t, s) {
		if skip[name] {
			continue
		}

		n++

		for _, role := range protectedSamples(s) {
			for _, a := range actions {
				if allowed, by := evaluate(t, doc, call(a, role, ctx...)); allowed {
					t.Errorf("%s allows %s on %s (by %s)", name, a, role, by)
				}
			}
		}
	}

	// The allow lists the issue names are among them.
	if n < 14 {
		t.Errorf("only %d allow-list documents were checked", n)
	}

	for _, name := range []string{
		"bound@tech-project-ack", "bound@tech-employee-ack", "bound@tech-ack-iam", "bound@tech-ack-eks", "bound@tech-grun",
	} {
		if _, ok := docs(t, s)[name]; !ok {
			t.Errorf("no document %s was checked", name)
		}
	}
}

// strongRoleMarkers are what a role name of the library is searched by in its
// source: a part of the names of the roles that give administrator access. A
// "deployer" marker found no literal in the library, so it is not one.
var strongRoleMarkers = []string{
	"accountaccessrole", "controltower", "stackset", "reservedsso", "aws-reserved", "breakglass", "break-glass",
}

var roleNameLike = regexp.MustCompile(`^[A-Za-z0-9+=,.@_/-]+$`)

// asRoleARN is the ARN a literal of the source stands for, as a role of the
// example account. Identity Center creates every AWSReservedSSO_ role under a
// path, which is how the permission-set roles are protected.
func asRoleARN(lit string) string {
	switch {
	case strings.HasPrefix(lit, "AWSReservedSSO_"):
		lit = "aws-reserved/sso.amazonaws.com/eu-central-1/" + lit + "x"
	case strings.HasPrefix(lit, "/"):
		lit = strings.TrimPrefix(lit, "/") + "x"
	}

	return "arn:part:iam::acct:role/" + lit
}

// libraryStrongRoleLiterals walks the library's own source (non-test files of
// pkg and cmd) and returns every string literal that looks like a role name and
// holds a strong marker, with the files it is in.
func libraryStrongRoleLiterals(t *testing.T) map[string][]string {
	t.Helper()

	out := map[string][]string{}

	for _, root := range []string{"..", filepath.Join("..", "..", "cmd")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			// This package holds the list under test: reading it would prove nothing.
			if d.IsDir() && filepath.Base(path) == "boundary" {
				return filepath.SkipDir
			}

			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}

			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}

			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}

				v, err := strconv.Unquote(lit.Value)
				if err != nil || !roleNameLike.MatchString(v) {
					return true
				}

				for _, m := range strongRoleMarkers {
					if strings.Contains(strings.ToLower(v), m) {
						out[v] = append(out[v], filepath.ToSlash(path))

						break
					}
				}

				return true
			})

			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	return out
}

// matchesProtected reports whether a role ARN is matched by a built-in
// protected pattern (the estate's own, Spec.ProtectedRoles, are not the
// library's to know).
func matchesProtected(arn string) bool {
	for _, p := range boundary.BuiltinProtectedRolePatterns("part") {
		if glob(p, arn, false) {
			return true
		}
	}

	return false
}

// A role is STRONG when it gives administrator access in an account, can mint
// that access (it can change another role's trust or policy), or is the way
// back into the account when the others are lost: the organization access
// role, the Control Tower and StackSets execution roles, the permission-set
// roles of Identity Center and the break-glass roles. Every strong role name
// the library creates, assumes or exempts must be matched by
// boundary.BuiltinProtectedRolePatterns; a new one fails here until it is added
// to the list (or listed in notStrong, with the reason). The deployer roles of
// an estate's own pipelines are the estate's to list in Spec.ProtectedRoles.
//
// The check reads the library's source for string literals that look like a
// role name and hold a marker (strongRoleMarkers). A name without any marker
// is not found: a new family of strong roles needs its marker added too.
func TestProtectedRolesMatchEveryStrongRoleTheLibraryNames(t *testing.T) {
	// literals the markers find that are not role names: the reason is why.
	notStrong := map[string]string{
		"break-glass":           "the name of a guard in the preflight report, not of a role",
		"break-glass-set":       "a flag of awsorgctl naming an assignment, not a role",
		"break-glass-principal": "a flag of awsorgctl naming a principal, not a role",
	}

	// The names the library is known to use, so that this test cannot pass by
	// finding nothing: where each one is in the source.
	known := map[string]string{
		"OrganizationAccountAccessRole":          "../fleet/",
		"AWSCloudFormationStackSetExecutionRole": "../engine/org/",
		"AWSReservedSSO_":                        "../drift/",
		"/aws-reserved/sso.amazonaws.com/":       "../drift/",
		"break-glass-":                           "../engine/sso/",
	}

	found := libraryStrongRoleLiterals(t)

	for name, where := range known {
		files, ok := found[name]
		if !ok {
			t.Errorf("the source scan does not see %q (expected in %s): the scan or the name moved", name, where)

			continue
		}

		if !slices.ContainsFunc(files, func(f string) bool { return strings.Contains(f, where) }) {
			t.Errorf("%q is in %v, expected in %s", name, files, where)
		}
	}

	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}

	sort.Strings(names)

	for _, n := range names {
		if _, ok := notStrong[n]; ok {
			continue
		}

		if !matchesProtected(asRoleARN(n)) {
			t.Errorf("the library names the role %q (%v), which no built-in protected pattern matches: add it to boundary.BuiltinProtectedRolePatterns", n, found[n])
		}
	}

	for n := range notStrong {
		if _, ok := found[n]; !ok {
			t.Errorf("notStrong lists %q, which the source no longer holds", n)
		}
	}
}

// every statement of the unchanged boundaries is what it was: the admin forms
// render the same in every mode, the new statements are not in them.
func TestAdminFormsCarryNoProtectedRoleStatement(t *testing.T) {
	for form, f := range allProtectedForms() {
		for _, name := range []string{"bound@admin", "bound@role-admin"} {
			doc := docs(t, protectedSpec(f.mode, f.legacyNames))[name]
			if strings.Contains(doc, "ProtectedRoles") || strings.Contains(doc, "ProtectedPolicies") {
				t.Errorf("%s %s carries a protected-role or protected-policy statement", form, name)
			}
		}
	}
}

// sizeSpec is every shape at once, in a form: both generations, the edge
// boundaries and extras that delegate each other.
func sizeSpec(t *testing.T, mode boundary.OrgAdminMode, legacyNames bool) boundary.Spec {
	t.Helper()

	s := protectedSpec(mode, legacyNames)
	s.ProtectedRoles = append(s.ProtectedRoles, "ops/admin-*")
	s.ProtectedPolicies = append(s.ProtectedPolicies, "ops/policy-*")
	s.Names.EdgeInstallation, s.Names.EdgeInstallationDeployer, s.Names.EdgeKeys = edgeName, deployerName, keysName
	s.Hierarchy[0].Delegates = append(s.Hierarchy[0].Delegates, edgeName, deployerName, keysName)
	s.Hierarchy = append(s.Hierarchy,
		boundary.Entry{Name: edgeName}, boundary.Entry{Name: deployerName, Delegates: []string{edgeName}}, boundary.Entry{Name: keysName})
	s.Extra = []boundary.Extra{topExtra(), leafExtra(t)}

	return s
}

// A managed policy is at most 6,144 characters without white space: every form
// of every boundary, with a representative hierarchy and Extras, fits.
func TestEveryBoundaryFormFitsTheManagedPolicyLimit(t *testing.T) {
	sizes := map[string]map[string]int{}

	var forms []string

	for form, f := range allProtectedForms() {
		forms = append(forms, form)

		s := sizeSpec(t, f.mode, f.legacyNames)
		if err := s.Validate(); err != nil {
			t.Fatalf("%s: %v", form, err)
		}

		for name, doc := range docs(t, s) {
			var b bytes.Buffer
			if err := json.Compact(&b, []byte(doc)); err != nil {
				t.Fatal(err)
			}

			if sizes[name] == nil {
				sizes[name] = map[string]int{}
			}

			sizes[name][form] = b.Len()

			if b.Len() > maxPolicyChars {
				t.Errorf("%s in form %s is %d characters, over IAM's %d", name, form, b.Len(), maxPolicyChars)
			}
		}
	}

	sort.Strings(forms)

	var table strings.Builder

	fmt.Fprintf(&table, "\n%-40s", "")

	for _, form := range forms {
		fmt.Fprintf(&table, " %*s", len(form), form)
	}

	names := make([]string, 0, len(sizes))
	for n := range sizes {
		names = append(names, n)
	}

	sort.Strings(names)

	for _, n := range names {
		fmt.Fprintf(&table, "\n%-40s", n)

		for _, form := range forms {
			fmt.Fprintf(&table, " %*d", len(form), sizes[n][form])
		}
	}

	t.Log(table.String())
}

// worstCaseRoles and worstCasePolicies are an estate's lists at their longest
// realistic: names of about 30 characters, neutral examples.
var (
	worstCaseRoles = []string{
		"pipeline-deployer-*", "pipeline-secrets-deployer-*", "*.app-session", "*.app-session-minter", "broker-*",
		"secret-reader-*", "config-publisher-*", "pipeline-state-writer-*", "release-signer-*", "ops/registry-admin-*",
	}
	worstCasePolicies = []string{
		"pipeline-deployer-*-secrets-*", "secret-reader-*-policy-*", "pipeline-secrets-deployer-*-state-*",
		"broker-*-grants-*", "config-publisher-*-policy-*", "release-signer-*-keys-*", "*.app-session-policy",
		"ops/registry-admin-*-policy",
	}
)

// With 10 protected roles and 8 protected policies of realistic length, the
// documents that carry the lists still fit IAM's limit; the table is the margin.
func TestWorstCaseProtectedListsFitTheManagedPolicyLimit(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		s := bothSpec()
		s.LegacyProjectNames = legacy
		s.ProtectedRoles = slices.Clone(worstCaseRoles)
		s.ProtectedPolicies = slices.Clone(worstCasePolicies)

		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}

		d := docs(t, s)

		for _, name := range []string{"bound@role-deployer", "bound@deploy", "bound@tech-iam", "bound@tech-capa"} {
			var b bytes.Buffer
			if err := json.Compact(&b, []byte(d[name])); err != nil {
				t.Fatal(err)
			}

			form := "final names"
			if legacy {
				form = "legacy names"
			}

			t.Logf("%-22s %-13s %5d characters, %5d to spare", name, form, b.Len(), maxPolicyChars-b.Len())

			if b.Len() > maxPolicyChars {
				t.Errorf("%s (%s) is %d characters, over IAM's %d", name, form, b.Len(), maxPolicyChars)
			}
		}
	}
}

// protectedPolicySamples are policy ARNs each protected policy pattern of s
// matches, in the example account.
func protectedPolicySamples(s boundary.Spec) []string {
	var out []string

	for _, p := range s.ProtectedPolicyPatterns() {
		p = strings.Replace(p, "iam::*:", "iam::acct:", 1)
		out = append(out, strings.ReplaceAll(p, "*", "x"))
	}

	return out
}

// CreatePolicyVersion on a protected policy is denied, and on an ordinary
// project policy, which the boundary allowed before, it is still allowed, in
// every OrgAdmin and name form.
func TestCreatePolicyVersionOnAProtectedPolicyIsDeniedAndOnAProjectPolicyAllowed(t *testing.T) {
	const ordinary = "arn:part:iam::acct:policy/devel-acme.app-policy"

	for form, f := range allProtectedForms() {
		s := protectedSpec(f.mode, f.legacyNames)
		all := docs(t, s)

		samples := protectedPolicySamples(s)
		if len(samples) != len(protectedPolicyExtras) {
			t.Fatalf("%d samples", len(samples))
		}

		for _, pf := range protectedFormsOf() {
			var ctx []any
			if pf.boundary != "" {
				ctx = ctxOf(allowedBoundaryARN(s, pf.boundary))
			}

			by := sidChangePolicies
			if pf.boundary == "" {
				by = pf.policyBy // CAPA and the node deny every IAM write already
			}

			for _, p := range samples {
				runChecks(t, all[pf.doc], []check{{
					name: form + " " + pf.doc + " CreatePolicyVersion " + p, req: call("iam:CreatePolicyVersion", p, ctx...), by: by,
				}})
			}

			if pf.boundary != "" {
				runChecks(t, all[pf.doc], []check{{
					name: form + " " + pf.doc + " CreatePolicyVersion on a project policy",
					req:  call("iam:CreatePolicyVersion", ordinary, ctx...), allow: true,
				}})
			}
		}
	}
}

// Every action of DenyChangeProtectedPolicies is denied on every protected
// policy pattern, the pre-creation of a name included, and allowed on an
// ordinary customer policy where the boundary allowed it before.
func TestProtectedPoliciesAreDeniedToTheNonAdminProvisioners(t *testing.T) {
	const ordinary = "arn:part:iam::acct:policy/devel-acme.app-policy"

	for form, f := range allProtectedForms() {
		s := protectedSpec(f.mode, f.legacyNames)
		all := docs(t, s)

		for _, pf := range protectedFormsOf() {
			var ctx []any
			if pf.boundary != "" {
				ctx = ctxOf(allowedBoundaryARN(s, pf.boundary))
			}

			by := sidChangePolicies
			if pf.boundary == "" {
				by = pf.policyBy
			}

			for _, a := range policyChangeActions {
				for _, p := range protectedPolicySamples(s) {
					runChecks(t, all[pf.doc], []check{{name: form + " " + pf.doc + " " + a + " " + p, req: call(a, p, ctx...), by: by}})
				}

				if pf.boundary != "" {
					runChecks(t, all[pf.doc], []check{{
						name: form + " " + pf.doc + " " + a + " on a project policy", req: call(a, ordinary, ctx...), allow: true,
					}})
				}
			}
		}
	}
}

// DenyChangeProtectedPolicies is in the three documents when the Spec lists
// protected policies and in no document when it does not; nothing else of the
// documents depends on the list.
func TestProtectedPoliciesStatementOnlyWhenListed(t *testing.T) {
	threeDocs := []string{"bound@role-deployer", "bound@deploy", "bound@tech-iam"}

	none := bothSpec()
	if got := none.ProtectedPolicyPatterns(); got != nil {
		t.Errorf("no ProtectedPolicies, patterns %v", got)
	}

	for name, doc := range docs(t, none) {
		if strings.Contains(doc, "ProtectedPolicies") {
			t.Errorf("%s carries the policy statement with no ProtectedPolicies", name)
		}
	}

	with := bothSpec()
	with.ProtectedPolicies = []string{"pipeline-deployer-*-secrets-*", "ops/policy-*"}

	want := []string{"arn:part:iam::*:policy/pipeline-deployer-*-secrets-*", "arn:part:iam::*:policy/ops/policy-*"}
	if got := with.ProtectedPolicyPatterns(); !slices.Equal(got, want) {
		t.Errorf("patterns %v, want %v", got, want)
	}

	// A fresh slice.
	with.ProtectedPolicyPatterns()[0] = "changed"

	if !slices.Equal(with.ProtectedPolicyPatterns(), want) {
		t.Error("the list is shared with the caller")
	}

	withDocs, noneDocs := docs(t, with), docs(t, none)

	for name, doc := range withDocs {
		has := strings.Contains(doc, "ProtectedPolicies")

		if has != slices.Contains(threeDocs, name) {
			t.Errorf("%s: policy statement present = %v", name, has)
		}

		if !slices.Contains(threeDocs, name) && doc != noneDocs[name] {
			t.Errorf("%s changed with ProtectedPolicies", name)
		}
	}

	for _, name := range threeDocs {
		st := statements(t, withDocs[name])[sidChangePolicies]
		if st.Effect != "Deny" || !slices.Equal(asList(st.Resource), want) {
			t.Errorf("%s: %+v", name, st)
		}

		got := asList(st.Action)
		slices.Sort(got)

		wantActions := slices.Clone(policyChangeActions)
		slices.Sort(wantActions)

		if !slices.Equal(got, wantActions) {
			t.Errorf("%s denies %v, want %v", name, got, wantActions)
		}
	}
}

func TestProtectedPoliciesAreValidated(t *testing.T) {
	check := func(policies ...string) error {
		s := currentSpec()
		s.ProtectedPolicies = policies

		return s.Validate()
	}

	for _, good := range [][]string{
		nil, {}, {"pipeline-deployer-*-secrets-*"}, {"ops/policy-*", "*.app-session-policy"}, {"a.b+c=d,e@f_g-h"}, {"*mid*"},
	} {
		if err := check(good...); err != nil {
			t.Errorf("%v refused: %v", good, err)
		}
	}

	for name, c := range map[string]struct {
		policies []string
		want     string
	}{
		"empty":           {[]string{""}, "ProtectedPolicies[0] is empty"},
		"every policy":    {[]string{"*"}, "names every policy"},
		"path stars":      {[]string{"x-*", "*/*"}, `ProtectedPolicies[1] "*/*" names every policy`},
		"an ARN":          {[]string{"arn:part:iam::*:policy/x-*"}, "not a policy path and name"},
		"white space":     {[]string{"a b"}, "not a policy path and name"},
		"a question mark": {[]string{"x?"}, "not a policy path and name"},
		"a repeat":        {[]string{"x-*", "x-*"}, `ProtectedPolicies[1] "x-*" repeats`},
		// the Spec's boundaries are named bound@...: DenyBoundaryPolicyEdit has them.
		"the prefix":        {[]string{"bound@*"}, "matches a boundary policy"},
		"a boundary":        {[]string{"bound@role-admin"}, "matches a boundary policy"},
		"a boundary glob":   {[]string{"bound@tech-*"}, "matches a boundary policy"},
		"a boundary suffix": {[]string{"*role-admin"}, "matches a boundary policy"},
		"a boundary middle": {[]string{"*@tech-ack-*"}, "matches a boundary policy"},
	} {
		err := check(c.policies...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}

	s := currentSpec()
	s.ProtectedPolicies = []string{"*"}

	if _, err := boundary.Policies(s); err == nil {
		t.Error("Policies rendered a Spec whose ProtectedPolicies is \"*\"")
	}
}

// The ACK IAM controller manages the roles that carry ACK's namespace tag with
// the Spec's ACK.IAMNamespace. It cannot put that tag on a protected role that
// does not carry it, nor take it off one: the tag would otherwise bring the
// protected role into the controller's scope. A slug role that already carries
// the tag is the control: there the controller may tag.
func TestACKIAMControllerCannotTagAProtectedRoleIntoItsScope(t *testing.T) {
	const nsTag = "services.k8s.aws/namespace"

	for form, f := range allProtectedForms() {
		s := protectedSpec(f.mode, f.legacyNames)
		ns := s.ACK.IAMNamespace
		slug := s.ACK.IAMRoleSlugs[0]

		doc, ok := docs(t, s)[s.Names.ACKControllerIAM]
		if !ok {
			t.Fatalf("%s: no document %s", form, s.Names.ACKControllerIAM)
		}

		// No allow-all: no Allow names every action on every resource.
		for sid, st := range statements(t, doc) {
			if st.Effect == "Allow" && slices.Contains(asList(st.Action), "*") && slices.Contains(asList(st.Resource), "*") {
				t.Errorf("%s: %s allows every action on every resource", form, sid)
			}
		}

		// A protected role whose name is also in the controller's slug scope: for
		// it only the tag condition stands between the controller and the role.
		inScope := "arn:part:iam::acct:role/devel-" + slug + "-breakglass"
		if !slices.ContainsFunc(s.ProtectedRolePatterns(), func(p string) bool {
			return glob(strings.Replace(p, "iam::*:", "iam::acct:", 1), inScope, false)
		}) {
			t.Fatalf("%s: %s is not protected", form, inScope)
		}

		if !glob("arn:part:iam::acct:role/*-"+slug+"-*", inScope, false) {
			t.Fatalf("%s: %s is not in the slug scope", form, inScope)
		}

		for _, role := range append(protectedSamples(s), inScope) {
			tag := []any{"aws:RequestTag/" + nsTag, ns, "aws:TagKeys", []string{nsTag}}

			for name, req := range map[string]request{
				"TagRole, the role untagged":          call("iam:TagRole", role, tag...),
				"TagRole, the role in another ns":     call("iam:TagRole", role, append(tag, "aws:ResourceTag/"+nsTag, "other-ns")...),
				"UntagRole, the role untagged":        call("iam:UntagRole", role, "aws:TagKeys", []string{nsTag}),
				"UntagRole, the role in another ns":   call("iam:UntagRole", role, "aws:TagKeys", []string{nsTag}, "aws:ResourceTag/"+nsTag, "other-ns"),
				"PutRolePolicy, the role untagged":    call("iam:PutRolePolicy", role),
				"PutRolePolicy, the role in other ns": call("iam:PutRolePolicy", role, "aws:ResourceTag/"+nsTag, "other-ns"),
			} {
				if allowed, by := evaluate(t, doc, req); allowed {
					t.Errorf("%s: %s allows %s on %s (by %s)", form, s.Names.ACKControllerIAM, name, role, by)
				}
			}
		}

		// The control: a slug role the controller manages, already tagged.
		owned := "arn:part:iam::acct:role/devel-" + slug + "-app"
		runChecks(t, doc, []check{
			{
				name: form + " TagRole on an owned slug role",
				req: call("iam:TagRole", owned, "aws:ResourceTag/"+nsTag, ns,
					"aws:RequestTag/"+nsTag, ns, "aws:TagKeys", []string{nsTag}),
				allow: true, by: "AllowManageManagedRole",
			},
			{
				name:  form + " UntagRole on an owned slug role",
				req:   call("iam:UntagRole", owned, "aws:ResourceTag/"+nsTag, ns, "aws:TagKeys", []string{nsTag}),
				allow: true, by: "AllowManageManagedRole",
			},
			{
				name: form + " TagRole on an untagged slug role",
				req:  call("iam:TagRole", owned, "aws:RequestTag/"+nsTag, ns, "aws:TagKeys", []string{nsTag}),
			},
		})
	}
}
