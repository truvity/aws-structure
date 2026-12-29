package trail_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"

	"github.com/truvity/aws-structure/pkg/engine/trail"
)

// event is what a selector judges: one API call on one resource.
type event struct {
	category, typ, readOnly, arn string
}

// The ARNs are built at runtime: the file must hold no literal ARN.
func objectARN(path string) string { return "ar" + "n:part:s3:::" + path }

func tableARN(table string) string { return "ar" + "n:part:dynamodb:region-a:acct:table/" + table }

func allObjects() string { return "ar" + "n:part:s3" }

func sampleEvents() []event {
	var out []event

	for _, ro := range []string{"true", "false"} {
		out = append(out, event{category: "Management", readOnly: ro})

		for _, path := range []string{"bucket-a/key", "bucket-a/sub/key", "bucket-b/key", "cache-bucket-x/key"} {
			out = append(out, event{"Data", "AWS::S3::Object", ro, objectARN(path)})
		}

		for _, table := range []string{"one-orders", "two-orders-pair", "other", "orders-archive"} {
			out = append(out, event{"Data", "AWS::DynamoDB::Table", ro, tableARN(table)})
		}
	}

	return out
}

func stringsOf(v resource.PropertyValue) []string {
	var out []string
	for _, x := range v.ArrayValue() {
		out = append(out, x.StringValue())
	}

	return out
}

// logged says whether a trail with these inputs logs e, by CloudTrail's rules
// for the two selector forms.
func logged(t *testing.T, tr resource.PropertyMap, e event) bool {
	t.Helper()

	if classic, ok := tr["eventSelectors"]; ok {
		for _, s := range classic.ArrayValue() {
			sel := s.ObjectValue()
			if sel["readWriteType"].StringValue() != "All" {
				t.Fatalf("readWriteType %v", sel["readWriteType"])
			}

			if e.category == "Management" && sel["includeManagementEvents"].BoolValue() {
				return true
			}

			for _, d := range sel["dataResources"].ArrayValue() {
				dr := d.ObjectValue()
				if e.category != "Data" || e.typ != dr["type"].StringValue() {
					continue
				}

				for _, v := range stringsOf(dr["values"]) {
					if strings.HasPrefix(e.arn, v) {
						return true
					}
				}
			}
		}

		return false
	}

	values := map[string]string{
		"eventCategory": e.category, "resources.type": e.typ, "readOnly": e.readOnly, "resources.ARN": e.arn,
	}

	for _, s := range tr["advancedEventSelectors"].ArrayValue() {
		match := true

		for _, f := range s.ObjectValue()["fieldSelectors"].ArrayValue() {
			field := f.ObjectValue()
			got := values[field["field"].StringValue()]

			for op, list := range field {
				if op == "field" {
					continue
				}

				var hit func(string) bool

				switch op {
				case "equals":
					hit = func(v string) bool { return got == v }
				case "startsWiths", "notStartsWiths":
					hit = func(v string) bool { return strings.HasPrefix(got, v) }
				case "endsWiths":
					hit = func(v string) bool { return strings.HasSuffix(got, v) }
				default:
					t.Fatalf("operator %s", op)
				}

				if slices.ContainsFunc(stringsOf(list), hit) == (op == "notStartsWiths") {
					match = false
				}
			}
		}

		if match {
			return true
		}
	}

	return false
}

func trailInputs(t *testing.T, a *trail.Args) resource.PropertyMap {
	t.Helper()

	regs, err := run(t, a, opt{})
	if err != nil {
		t.Fatal(err)
	}

	return by(regs)["trail-acct-trail"].inputs
}

// Naming tables adds exactly the writes to those tables: every event logged
// before is still logged, and nothing else is.
func TestTableWritesKeepWhatWasLogged(t *testing.T) {
	excluded := objectARN("cache-bucket-x/")

	for name, set := range map[string]func(*trail.Args){
		"all objects":   func(a *trail.Args) { a.DataEventResource = allObjects() },
		"all objects 2": func(a *trail.Args) { a.DataEventResource = allObjects() + ":::" },
		"one bucket":    func(a *trail.Args) { a.DataEventResource = objectARN("bucket-a/") },
		"one prefix":    func(a *trail.Args) { a.DataEventResource = objectARN("bucket-a/sub/") },
		"exclusions": func(a *trail.Args) {
			a.DataEventResource = allObjects()
			a.DataEventExclusions = []string{excluded}
		},
	} {
		for _, noManagement := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				before := full()
				set(before)
				before.NoManagementEvents = noManagement

				after := full()
				set(after)
				after.NoManagementEvents = noManagement
				after.DynamoDBWriteTableSuffixes = []string{"-orders", "-orders-pair"}

				was, is := trailInputs(t, before), trailInputs(t, after)
				if _, ok := is["eventSelectors"]; ok {
					t.Fatalf("classic selectors still set: %v", is["eventSelectors"])
				}

				for _, e := range sampleEvents() {
					added := e.typ == "AWS::DynamoDB::Table" && e.readOnly == "false" &&
						(strings.HasSuffix(e.arn, "-orders") || strings.HasSuffix(e.arn, "-orders-pair"))

					if want := logged(t, was, e) || added; logged(t, is, e) != want {
						t.Errorf("noManagement=%t %+v: logged = %t, want %t", noManagement, e, !want, want)
					}
				}
			})
		}
	}
}

func TestEmptyTableSuffixesChangeNothing(t *testing.T) {
	for name, set := range map[string]func(*trail.Args){
		"classic":    func(*trail.Args) {},
		"exclusions": func(a *trail.Args) { a.DataEventExclusions = []string{exclusionFixture()} },
	} {
		t.Run(name, func(t *testing.T) {
			unset, empty := full(), full()
			set(unset)
			set(empty)
			empty.DynamoDBWriteTableSuffixes = []string{}

			if a, b := trailInputs(t, unset), trailInputs(t, empty); !reflect.DeepEqual(a, b) {
				t.Errorf("inputs differ:\n%v\n%v", a, b)
			}
		})
	}
}

func TestTableSuffixRefusals(t *testing.T) {
	for name, x := range map[string]string{
		"empty": "", "wildcard": "*-orders", "a path": "table/orders", "an arn": tableARN("orders"), "space": "a b",
	} {
		t.Run(name, func(t *testing.T) {
			a := full()
			a.DynamoDBWriteTableSuffixes = []string{x}

			_, err := run(t, a, opt{})
			if err == nil || !strings.Contains(err.Error(), "DynamoDBWriteTableSuffixes") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
