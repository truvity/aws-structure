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

// The boundary is an allowlist of two statements on the installation tag, each
// guarded against an empty tag.
func TestEdgeInstallationAllowsOnlySigningKeysAndItemsOfItsOwnInstallation(t *testing.T) {
	doc := docs(t, edgeSpec())[edgeName]
	st := statements(t, doc)

	k := st["AllowKMSSignOwnInstallationKeys"]
	wantKeys := []string{"kms:DeriveSharedSecret", "kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"}
	if !slices.Equal(slices.Sorted(slices.Values(asList(k.Action))), wantKeys) {
		t.Errorf("key actions %v, want exactly %v", asList(k.Action), wantKeys)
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

	for sid, s := range map[string]fullStatement{"keys": k, "tables": d} {
		eq := s.Condition["StringEquals"]
		if len(s.Condition) != 2 || len(eq) != 2 ||
			eq["aws:ResourceTag/installation"] != "${aws:PrincipalTag/installation}" {
			t.Errorf("%s: condition %v, want the installation tag match, the account match and the non-empty guard", sid, s.Condition)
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

	if len(st) != 3 {
		t.Errorf("%d statements, want the two allows and DenyIAM", len(st))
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
