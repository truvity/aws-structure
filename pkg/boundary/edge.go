package boundary

import (
	"fmt"

	"github.com/truvity/aws-structure/policy"
)

// The edge installation boundary. An edge installation is one vendor and one
// customer: one edge gateway, spanning every site behind it. Its role runs a
// session service that signs tokens with KMS keys and keeps its state in one
// DynamoDB table.
//
// The boundary reads one principal tag, installation, and matches it to the
// resource tag of the same name. A new site of the installation needs no IAM
// change: its keys are usable as soon as they carry the installation tag.
// Inside one installation IAM does not keep the sites apart; the service's own
// per-site keys and scopes do.

// tagInstallation is the principal tag naming the installation.
const tagInstallation = "${aws:PrincipalTag/installation}"

// The alias patterns of the two kinds of key an edge installation uses. Each
// is one string, shared with the boundaries of the roles that create the
// keys, so the creating side and the using side cannot drift apart. A pattern
// is matched against the alias names of a key (kms:ResourceAliases), not an
// ARN.
const (
	// edgeSessionAlias holds the signing keys of the sites: one alias per key,
	// under "alias/<vendor>/<customer>/edge/session/". The vendor is not a
	// principal tag of the session role, so it is a wildcard here; the pin works
	// together with the installation-tag match, which names the installation.
	edgeSessionAlias = "alias/*/*/edge/session/*"
	// edgeWrappingAlias is the one key-agreement key of an installation, outside
	// the session alias space.
	edgeWrappingAlias = "alias/*/*/edge/installation/wrapping"
)

// edgeProtectedTagKeys are the tag keys the access decision, or the naming of
// the installation, rests on. The role may set none of them on a session.
var edgeProtectedTagKeys = []string{"installation", "customer", "cluster", "component", "project"}

// ownInstallation is the condition of both allows: the resource carries the
// principal's installation tag and lives in the principal's own account, and
// the principal's tag is not empty. A tag value may be an empty string, and an
// empty value on both sides would otherwise match; StringLike "?*" needs at
// least one character, and a missing tag fails it too.
func ownInstallation() []policy.Condition {
	return []policy.Condition{
		cond(condStringEquals, "aws:ResourceTag/installation", tagInstallation),
		cond(condStringEquals, "aws:ResourceAccount", "${aws:PrincipalAccount}"),
		cond("StringLike", "aws:PrincipalTag/installation", "?*"),
	}
}

// ownKeyOfKind adds to ownInstallation the floor on what kind of key it is: its
// key spec and usage, and, as the alias pin works together with the
// installation-tag match, an alias of the given pattern. A key with no alias
// has an empty alias set, and ForAnyValue is false on an empty set, so an
// unaliased key never matches.
func ownKeyOfKind(spec, usage, alias string) []policy.Condition {
	return append(ownInstallation(),
		cond(condStringEquals, "kms:KeySpec", spec),
		cond(condStringEquals, "kms:KeyUsage", usage),
		cond("ForAnyValue:StringLike", "kms:ResourceAliases", alias),
	)
}

// edgeInstallation is the boundary of an edge installation's role. It allows
// two things, both on resources in the role's own account whose installation
// tag equals the role's:
//
//   - the KMS actions of the service's two kinds of key, each on that kind
//     only. Sign and GetPublicKey on a P-256 signing key under the session
//     alias space; DeriveSharedSecret and GetPublicKey on the P-384
//     key-agreement key under the wrapping alias (GetPublicKey reads its public
//     half at start); DescribeKey on any key of the installation. A key of
//     another type, or one with no alias or an alias outside the pattern, is
//     refused even when it carries the installation tag. No Decrypt, Encrypt,
//     ReEncrypt, GenerateDataKey or Verify: the service signs and publishes
//     public halves, and agrees a key; it does not wrap or unwrap data;
//   - the item actions of a DynamoDB table (reads by key and query, writes,
//     deletes and the condition check a transaction carries). No Scan, no
//     table creation, deletion or settings, no DescribeTable, and no stream
//     action. The Resource, table/*, also covers a table's indexes and
//     streams (IAM's * spans a "/"), so a Query on an index is allowed, and it
//     is still gated by the table's installation tag; the table's tag, not the
//     index, is what the condition reads. Transactions (TransactWriteItems,
//     TransactGetItems) are authorized by the item actions they carry, so
//     they work on the role's own tables; there is no transaction action to
//     grant or deny.
//
// Nothing else is allowed: no S3, ECR, SSM, Secrets Manager, STS, SQS or IAM
// action, and no key or table administration. Three Denies state it outright,
// because the access decision rests on tags, and a tag that the role itself
// could change would let it widen its own reach:
//
//   - DenyIAM, as on the project workload boundary: the delegation chain ends
//     here. The role cannot tag, untag or pass a role, nor touch a role's
//     boundary, so the tags it carries cannot be changed from inside.
//   - DenyTagChangeOnKeysAndTables: the role cannot tag or untag a key or a
//     table, whatever the tag key. It tags nothing in its work, so no key list
//     is needed; one would only add ways to be wrong (a spelling of a key, a
//     key added later, an untag request that names none). Creating a key or
//     a table with tags is authorized as a tag action too, and is refused here
//     as well, though no Allow reaches it.
//   - DenySessionTagsOnProtectedKeys: the role cannot pass a session tag that
//     names one of the protected keys, so a chained session cannot carry a
//     different installation. The match ignores case, because a session tag
//     key is not case-sensitive in a role's tags. It governs only the
//     sessions this role itself creates (role chaining); the session the role
//     runs in is set when it is assumed, by the role's trust policy, which no
//     boundary statement reaches.
//
// A boundary limits only the role it is attached to. These Denies do not stop
// another principal from tagging a key or a table, and do not decide who may
// set session tags when the role is assumed: the trust policy of the role
// and the policies of the principals that tag keys and tables do that.
func (s *Spec) edgeInstallation() (string, error) {
	return marshal(s.Names.EdgeInstallation, []policy.Statement{
		{
			Sid: "AllowSignOwnSessionKeys", Effect: allow,
			Action:   []string{"kms:Sign", "kms:GetPublicKey"},
			Resource: star(), Condition: ownKeyOfKind("ECC_NIST_P256", "SIGN_VERIFY", edgeSessionAlias),
		},
		{
			Sid: "AllowDeriveOwnWrappingKey", Effect: allow,
			Action:   []string{"kms:DeriveSharedSecret", "kms:GetPublicKey"},
			Resource: star(), Condition: ownKeyOfKind("ECC_NIST_P384", "KEY_AGREEMENT", edgeWrappingAlias),
		},
		{
			Sid: "AllowDescribeOwnInstallationKeys", Effect: allow,
			Action: []string{"kms:DescribeKey"}, Resource: star(), Condition: ownInstallation(),
		},
		{
			// DynamoDB evaluates aws:ResourceTag on a table for its item actions, so
			// the tag scopes them as it does the keys. A transaction is authorized
			// by the item actions it carries (there is no action of its own), so
			// it works on the role's own tables.
			Sid: "AllowDynamoDBOwnInstallationTables", Effect: allow,
			Action: []string{
				"dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem",
				"dynamodb:UpdateItem", "dynamodb:ConditionCheckItem", "dynamodb:DeleteItem",
			},
			Resource:  []string{fmt.Sprintf("arn:%s:dynamodb:*:*:table/*", s.Partition)},
			Condition: ownInstallation(),
		},
		{Sid: "DenyIAM", Effect: deny, Action: []string{"iam:*"}, Resource: star()},
		{
			Sid: "DenyTagChangeOnKeysAndTables", Effect: deny, Resource: star(),
			Action: []string{"kms:TagResource", "kms:UntagResource", "dynamodb:TagResource", "dynamodb:UntagResource"},
		},
		{
			Sid: "DenySessionTagsOnProtectedKeys", Effect: deny, Action: []string{"sts:TagSession"}, Resource: star(),
			Condition: []policy.Condition{cond("ForAnyValue:StringEqualsIgnoreCase", "aws:TagKeys", edgeProtectedTagKeys...)},
		},
	})
}
