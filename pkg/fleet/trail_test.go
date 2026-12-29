package fleet_test

import (
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/truvity/aws-structure/pkg/fleet"
)

func TestTrailRefusesTableSuffixesOfAnUnknownAccount(t *testing.T) {
	err := pulumi.RunErr(func(ctx *pulumi.Context) error {
		return members().Trail(ctx, quiet(), fleet.TrailArgs{
			DynamoDBWriteTableSuffixes: map[string][]string{"nowhere": {"-orders"}},
		})
	}, pulumi.WithMocks("proj", "stack", &recorder{}))
	if err == nil || !strings.Contains(err.Error(), "no account of the fleet") {
		t.Fatalf("err = %v", err)
	}
}
