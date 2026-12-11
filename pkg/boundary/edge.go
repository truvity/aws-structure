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

// edgeInstallation is the boundary of an edge installation's role. It allows
// two things, both on resources in the role's own account whose installation
// tag equals the role's:
//
//   - the KMS actions that sign and verify a token's origin: Sign,
//     GetPublicKey, DescribeKey and DeriveSharedSecret. No Decrypt, Encrypt,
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
// action, and no key or table administration. DenyIAM states the last part
// outright, as on the project workload boundary: the delegation chain ends
// here, the role cannot tag, re-tag or pass a role, so the installation tag
// it carries cannot be changed from inside.
func (s *Spec) edgeInstallation() (string, error) {
	return marshal(s.Names.EdgeInstallation, []policy.Statement{
		{
			Sid: "AllowKMSSignOwnInstallationKeys", Effect: allow,
			Action:   []string{"kms:Sign", "kms:GetPublicKey", "kms:DescribeKey", "kms:DeriveSharedSecret"},
			Resource: star(), Condition: ownInstallation(),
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
	})
}
