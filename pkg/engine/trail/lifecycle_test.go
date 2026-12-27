package trail_test

import (
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
)

var versionedLifecycles = map[string]struct {
	id, class      string
	transitionDays float64
}{
	"trail-acct-lifecycle":         {"cloudtrail-archive", "GLACIER", 90},
	"trail-acct-replica-lifecycle": {"glacier-ir-transition", "GLACIER_IR", 0},
}

// wantArchiveRule is the rule each versioned bucket has with the option off.
func wantArchiveRule(id, class string, days float64) resource.PropertyMap {
	return resource.NewPropertyMapFromMap(map[string]any{
		"id":          id,
		"status":      "Enabled",
		"transitions": []any{map[string]any{"days": days, "storageClass": class}},
		"expiration":  map[string]any{"days": 365},
	})
}

func lifecycleRules(t *testing.T, expire bool, name string) []resource.PropertyValue {
	t.Helper()

	args := full()
	args.ExpireNoncurrentVersions = expire

	regs, err := run(t, args, opt{})
	if err != nil {
		t.Fatal(err)
	}

	return by(regs)[name].inputs["rules"].ArrayValue()
}

func wantRules(t *testing.T, name string, got []resource.PropertyValue, want ...resource.PropertyMap) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("%s: %d rules, want %d: %v", name, len(got), len(want), got)
	}

	for i := range want {
		if !got[i].DeepEquals(resource.NewProperty(want[i])) {
			t.Errorf("%s rule %d\n got %v\nwant %v", name, i, got[i], want[i])
		}
	}
}

func TestNoncurrentVersionsKeptByDefault(t *testing.T) {
	for name, w := range versionedLifecycles {
		wantRules(t, name, lifecycleRules(t, false, name), wantArchiveRule(w.id, w.class, w.transitionDays))
	}
}

func TestExpireNoncurrentVersions(t *testing.T) {
	for name, w := range versionedLifecycles {
		archive := wantArchiveRule(w.id, w.class, w.transitionDays)
		archive["noncurrentVersionExpiration"] = resource.NewProperty(
			resource.NewPropertyMapFromMap(map[string]any{"noncurrentDays": 30}))

		markers := resource.NewPropertyMapFromMap(map[string]any{
			"id":         "expired-delete-markers",
			"status":     "Enabled",
			"expiration": map[string]any{"expiredObjectDeleteMarker": true},
		})

		wantRules(t, name, lifecycleRules(t, true, name), archive, markers)
	}
}

func TestExpireNoncurrentVersionsLeavesTheAccessLogBucket(t *testing.T) {
	got := lifecycleRules(t, true, "trail-acct-access-log-lifecycle")

	wantRules(t, "access log", got, resource.NewPropertyMapFromMap(map[string]any{
		"id":         "expire-logs",
		"status":     "Enabled",
		"expiration": map[string]any{"days": 365},
	}))
}
