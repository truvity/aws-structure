package backend_test

import (
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/truvity/aws-structure/pkg/backend"
)

func s3Spec() backend.Bucket {
	b := spec()
	b.S3Encryption = true

	return b
}

func TestS3EncryptionKeepsKeyAndReplicaKey(t *testing.T) {
	rec := deploy(t, s3Spec())

	for _, name := range []string{"pulumi-state-acct/bucket-encryption", "pulumi-state-acct-replica/bucket-encryption"} {
		enc := rules(t, rec, name)
		if !strings.Contains(enc, "AES256") || !strings.Contains(enc, "SSE-C") || strings.Contains(enc, "aws:kms") {
			t.Errorf("%s must be SSE-S3: %s", name, enc)
		}
	}

	// The keys stay: the secrets provider uses one, old objects need both.
	for _, name := range []string{"pulumi-state-acct/kms-key", "pulumi-state-acct/kms-alias", "pulumi-state-acct-replica/kms-key"} {
		if _, ok := rec.inputs[name]; !ok {
			t.Errorf("%s must stay declared", name)
		}
	}

	pol := str(t, rec, "pulumi-state-acct-replica/replication-policy", "policy")
	if strings.Contains(pol, "kms:") {
		t.Errorf("the replication role needs no key: %s", pol)
	}

	if !strings.Contains(pol, "s3:ReplicateObject") {
		t.Errorf("the replication role still replicates: %s", pol)
	}

	cfg := rules(t, rec, "pulumi-state-acct-replica/replication-config")
	if strings.Contains(cfg, "encryptionConfiguration") || strings.Contains(cfg, "sourceSelectionCriteria") {
		t.Errorf("replication must not ask for KMS: %s", cfg)
	}
}

func TestNoReplicaKey(t *testing.T) {
	b := s3Spec()
	b.NoReplicaKey = true

	rec := deploy(t, b)

	for _, name := range []string{"pulumi-state-acct-replica/kms-key", "pulumi-state-acct-replica/kms-alias"} {
		if _, ok := rec.inputs[name]; ok {
			t.Errorf("%s must not be declared", name)
		}
	}

	if _, ok := rec.inputs["pulumi-state-acct-replica/bucket"]; !ok {
		t.Error("the replica bucket stays")
	}
}

func TestDynamicExistingKey(t *testing.T) {
	b := s3Spec()
	b.DynamicExistingKeyARN = pulumi.String(existingKey)
	b.LegacyKeyAlias = "alias/acct-retired"

	rec := deploy(t, b)

	if got := str(t, rec, "pulumi-state-acct/kms-alias", "targetKeyId"); got != existingKey {
		t.Errorf("alias target = %q, want %q", got, existingKey)
	}

	if got := str(t, rec, "pulumi-state-acct/kms-legacy-alias", "targetKeyId"); got != "keyid-of-pulumi-state-acct/kms-key" {
		t.Errorf("legacy alias target = %q", got)
	}
}

func TestS3EncryptionValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(*backend.Bucket)
		want string
	}{
		{"replica key with KMS buckets", func(b *backend.Bucket) { b.NoReplicaKey = true }, "NoReplicaKey needs S3Encryption"},
		{"two existing keys", func(b *backend.Bucket) {
			b.ExistingKeyARN = existingKey
			b.DynamicExistingKeyARN = pulumi.String(existingKey)
		}, "exclude each other"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := spec()
			b.Region = "region-a"
			tc.edit(&b)

			err := b.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
