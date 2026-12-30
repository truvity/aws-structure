package fleet_test

import (
	"strings"
	"sync"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/truvity/aws-structure/pkg/registry"
)

// policyRecorder keeps the document of every IAM policy by resource name.
type policyRecorder struct {
	mu   sync.Mutex
	docs map[string]string
}

func (r *policyRecorder) NewResource(args pulumi.MockResourceArgs) (string, resource.PropertyMap, error) {
	if args.TypeToken == "aws:iam/policy:Policy" {
		r.mu.Lock()
		r.docs[args.Name] = args.Inputs["policy"].StringValue()
		r.mu.Unlock()
	}

	out := args.Inputs.Copy()
	out["arn"] = resource.NewProperty("arn-of-" + args.Name)

	return args.Name + "-id", out, nil
}

func (*policyRecorder) Call(pulumi.MockCallArgs) (resource.PropertyMap, error) {
	return resource.PropertyMap{}, nil
}

func runIAM(t *testing.T, own map[string][]registry.Boundary) (map[string]string, error) {
	t.Helper()

	rec := &policyRecorder{docs: map[string]string{}}
	err := pulumi.RunErr(func(ctx *pulumi.Context) error {
		a := iamArgs()
		a.AccountBoundaries = own

		return members().IAM(ctx, quiet(), a)
	}, pulumi.WithMocks("proj", "stack", rec))

	return rec.docs, err
}

// One account gets its own document under the same resource name; every other
// policy stays as it was.
func TestAccountBoundariesChangeOneAccountOnly(t *testing.T) {
	const changed, own = "iam-a-boundary-boundary", `{"Version":"own"}`

	before, err := runIAM(t, nil)
	if err != nil {
		t.Fatal(err)
	}

	after, err := runIAM(t, map[string][]registry.Boundary{"a": {{Name: "boundary", Document: own}}})
	if err != nil {
		t.Fatal(err)
	}

	if len(before) < 3 || len(after) != len(before) {
		t.Fatalf("%d policies with the override, %d without", len(after), len(before))
	}

	for name, doc := range before {
		want := doc
		if name == changed {
			want = own
		}

		if after[name] != want {
			t.Errorf("%s: document %q, want %q", name, after[name], want)
		}
	}

	if after[changed] != own {
		t.Errorf("no policy %s: %v", changed, after)
	}
}

func TestAccountBoundariesRefusals(t *testing.T) {
	b := func(names ...string) (out []registry.Boundary) {
		for _, n := range names {
			out = append(out, registry.Boundary{Name: n, Document: "{}"})
		}

		return out
	}

	for name, tc := range map[string]struct {
		own  map[string][]registry.Boundary
		want string
	}{
		"unknown account": {map[string][]registry.Boundary{"zzz": b("boundary")}, `names "zzz", which is no account`},
		"dropped policy":  {map[string][]registry.Boundary{"a": nil}, "want the names of Boundaries"},
		"added policy":    {map[string][]registry.Boundary{"a": b("boundary", "other")}, "want the names of Boundaries"},
		"renamed policy":  {map[string][]registry.Boundary{"a": b("other")}, "want the names of Boundaries"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := runIAM(t, tc.own); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
}
