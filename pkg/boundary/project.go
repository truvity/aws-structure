package boundary

import (
	"fmt"

	"github.com/truvity/aws-structure/policy"
)

// The project boundaries. A project's infrastructure is created by its
// builder role (ProjectACK; EmployeeACK for an employee sandbox), which every
// ACK controller assumes for the project's namespaces, and the roles the
// builder creates for the project's pods carry ProjectWorkload.
//
// One document serves every account and project: both read the principal's
// own role tags, project and cluster (${aws:PrincipalTag/...}). The tags are
// the anchor. A builder may create and tag its own roles; if it could re-tag
// one with another project, that role would reach the other project's data,
// so the builder boundaries deny setting "project" or "cluster" to a value
// other than the builder's own, and removing either.
//
// Naming, final form: roles and policies "<cluster>-<project>.<name>"
// (IAM allows "." in these names, so a project "x" never reaches "x-y");
// buckets "<ProjectBucketPrefix><cluster>-<project>-<name>"; KMS aliases
// "alias/<cluster>-<project>-<name>" (aliases and buckets cannot hold "."; no
// project name may be a hyphen-prefix of another); ECR repositories
// "<project>/...". The transition form (Spec.LegacyProjectNames) also accepts
// "<cluster>-*<project>-*" for roles and policies and
// "<prefix><cluster>-*<project>-*" for buckets.

const (
	tagProject = "${aws:PrincipalTag/project}"
	tagCluster = "${aws:PrincipalTag/cluster}"

	// tagNameComponent is the principal tag naming a role's component;
	// componentAuditSeal is the audit seal's.
	tagNameComponent   = "component"
	componentAuditSeal = "audit-seal"
	// tagNameSharedRecipient marks a key every project's component of that
	// kind may use as a recipient; sharedRecipientAudit is the audit one.
	tagNameSharedRecipient = "shared-recipient"
	sharedRecipientAudit   = "audit"
)

// projectRoles returns the role ARN patterns a builder may name.
func (s *Spec) projectRoles(legacy bool) []string {
	out := []string{s.roleARN(tagCluster + "-" + tagProject + ".*")}
	if legacy {
		out = append(out, s.roleARN(tagCluster+"-*"+tagProject+"-*"))
	}

	return out
}

// projectPolicies returns the managed policy ARN patterns a builder may name.
func (s *Spec) projectPolicies(legacy bool) []string {
	out := []string{fmt.Sprintf("arn:%s:iam::*:policy/%s-%s.*", s.Partition, tagCluster, tagProject)}
	if legacy {
		out = append(out, fmt.Sprintf("arn:%s:iam::*:policy/%s-*%s-*", s.Partition, tagCluster, tagProject))
	}

	return out
}

// projectBuckets returns the bucket ARN patterns of the project, or of its
// objects. The legacy pattern subsumes the canonical one.
func (s *Spec) projectBuckets(legacy, objects bool) []string {
	suffix := ""
	if objects {
		suffix = "/*"
	}

	if legacy {
		return []string{fmt.Sprintf("arn:%s:s3:::%s%s-*%s-*%s", s.Partition, s.ProjectBucketPrefix, tagCluster, tagProject, suffix)}
	}

	return []string{fmt.Sprintf("arn:%s:s3:::%s%s-%s-*%s", s.Partition, s.ProjectBucketPrefix, tagCluster, tagProject, suffix)}
}

func ownProject() policy.Condition {
	return cond(condStringEquals, "aws:ResourceTag/project", tagProject)
}

func (s *Spec) projectACK() (string, error) {
	return s.builder(s.Names.ProjectACK, s.LegacyProjectNames)
}

// employeeACK is the project builder for an employee sandbox: the same
// document under its own name, in the final form only (a sandbox has no
// legacy names). Its project tag is the sandbox's own ("emp-<name>" or
// whatever the caller chooses), so a sandbox reaches nothing of any project
// and no project reaches the sandbox. Having its own name lets the caller
// grant, delegate and tighten it separately from the project builders.
func (s *Spec) employeeACK() (string, error) {
	return s.builder(s.Names.EmployeeACK, false)
}

// builder is the document of a builder role. See the package comment above for
// what it allows; what it does not: object-level S3, SSM, DynamoDB, SQS, users,
// instance profiles, OIDC providers, key policies and grants, and retiring a
// key. DynamoDB and SQS are left out because no project uses them yet (add a
// reviewed statement with the first user), and the policy size limit is 6,144
// characters.
func (s *Spec) builder(name string, legacy bool) (string, error) {
	roles := s.projectRoles(legacy)
	policies := s.projectPolicies(legacy)
	workload := cond("ArnLike", condPermissionsBoundary, s.DelegateARNs(name)...)
	own := ownProject()

	stmts := []policy.Statement{
		{Sid: "AllowIAMRead", Effect: allow, Action: []string{"iam:Get*", "iam:List*"}, Resource: star()},
		{
			Sid: "AllowCreateWorkloadRole", Effect: allow, Action: []string{actionCreateRole}, Resource: roles,
			Arrays: policy.ArrayResource,
			Condition: []policy.Condition{
				workload,
				cond(condStringEquals, "aws:RequestTag/project", tagProject),
				cond(condStringEquals, "aws:RequestTag/cluster", tagCluster),
			},
		},
		{
			Sid: "AllowSetWorkloadBoundary", Effect: allow, Action: []string{actionPutRoleBoundary}, Resource: roles,
			Arrays: policy.ArrayResource, Condition: []policy.Condition{workload, own},
		},
		{
			Sid: "AllowManageOwnRole", Effect: allow,
			Action: []string{
				"iam:UpdateRole", "iam:UpdateRoleDescription", "iam:UpdateAssumeRolePolicy", "iam:DeleteRole",
				"iam:TagRole", "iam:UntagRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
			},
			Resource: roles, Arrays: policy.ArrayResource, Condition: []policy.Condition{own},
		},
		{
			Sid: "AllowAttachOwnPolicy", Effect: allow, Action: []string{"iam:AttachRolePolicy", "iam:DetachRolePolicy"},
			Resource: roles, Arrays: policy.ArrayResource,
			Condition: []policy.Condition{own, condList("ArnLike", "iam:PolicyARN", policies)},
		},
		{
			Sid: "AllowManageOwnPolicy", Effect: allow,
			Action: []string{
				"iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
				"iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
			},
			Resource: policies, Arrays: policy.ArrayResource,
		},
		{
			Sid: "AllowPassOwnRoleToPodIdentity", Effect: allow, Action: []string{"iam:PassRole"}, Resource: roles,
			Arrays: policy.ArrayResource, Condition: []policy.Condition{passedToPods()},
		},
		s.podIdentityStatement(tagCluster, "*"),
		{
			Sid: "AllowOwnBucketAdmin", Effect: allow,
			Action: []string{
				"s3:CreateBucket", "s3:ListBucket", "s3:GetBucket*", "s3:PutBucket*", "s3:DeleteBucket*",
				"s3:Get*Configuration", "s3:Put*Configuration",
			},
			Resource: s.projectBuckets(legacy, false), Arrays: policy.ArrayResource,
		},
		{Sid: "AllowBucketList", Effect: allow, Action: []string{"s3:ListAllMyBuckets"}, Resource: star()},
		{
			// A key has no tag before it exists, so creation is conditioned on the
			// request tag. CreateKey with Tags is also authorized as
			// kms:TagResource on that key, so it is allowed here too, under the
			// same request tag and only where the key carries no project tag (a
			// key of another project is never retagged). A deny on untagged keys
			// is not possible here: AWS authorizes that TagResource against the
			// new, still untagged key. Keeping an untagged key from being
			// claimed is the account owner's rule: every customer-managed key
			// carries a project tag.
			Sid: "AllowCreateKey", Effect: allow, Action: []string{"kms:CreateKey", "kms:TagResource"}, Resource: star(),
			Condition: []policy.Condition{
				cond(condStringEquals, "aws:RequestTag/project", tagProject),
				cond("Null", "aws:ResourceTag/project", "true"),
			},
		},
		{
			Sid: "AllowManageOwnKey", Effect: allow,
			Action: []string{
				"kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags",
				"kms:ListKeyPolicies", "kms:TagResource", "kms:UntagResource", "kms:UpdateKeyDescription",
				"kms:EnableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation", "kms:CreateAlias",
				"kms:UpdateAlias", "kms:DeleteAlias",
			},
			Resource: star(), Condition: []policy.Condition{own},
		},
		{
			Sid: "AllowOwnAlias", Effect: allow, Action: []string{"kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"},
			Resource: []string{fmt.Sprintf("arn:%s:kms:*:*:alias/%s-%s-*", s.Partition, tagCluster, tagProject)},
		},
		{Sid: "AllowKeyList", Effect: allow, Action: []string{"kms:ListAliases", "kms:ListKeys"}, Resource: star()},

		// Guards. The Denies on create and tag compare values (setting the
		// builder's own value is fine); the Deny on untag forbids removing either key.
		{
			Sid: "DenyRetagProjectOrCluster", Effect: deny, Action: []string{"iam:TagRole", actionCreateRole},
			Resource: star(),
			Condition: []policy.Condition{
				cond("Null", "aws:RequestTag/project", "false"),
				cond("StringNotEquals", "aws:RequestTag/project", tagProject),
			},
		},
		{
			Sid: "DenyRetagClusterTag", Effect: deny, Action: []string{"iam:TagRole", actionCreateRole},
			Resource: star(),
			Condition: []policy.Condition{
				cond("Null", "aws:RequestTag/cluster", "false"),
				cond("StringNotEquals", "aws:RequestTag/cluster", tagCluster),
			},
		},
		{
			// component=audit-seal is reserved (owner, arch round CM): it opens
			// the environment's shared audit recipient key
			// (AllowKMSSharedAuditRecipient in the workload boundary), so only
			// kernel's audit builder, outside this boundary, mints it. A
			// project's builder may neither create a role with it nor add it.
			Sid: "DenyAuditSeal", Effect: deny, Action: []string{"iam:TagRole", actionCreateRole},
			Resource:  star(),
			Condition: []policy.Condition{cond(condStringEquals, "aws:RequestTag/"+tagNameComponent, componentAuditSeal)},
		},
		{
			Sid: "DenyUntagProjectOrCluster", Effect: deny, Action: []string{"iam:UntagRole"}, Resource: star(),
			Condition: []policy.Condition{cond("ForAnyValue:StringEquals", "aws:TagKeys", "project", "cluster")},
		},
		{
			Sid: "DenyKeyRetirement", Effect: deny, Action: []string{"kms:ScheduleKeyDeletion", "kms:DisableKey"},
			Resource: star(),
		},
	}

	if legacy {
		// A legacy pattern "<cluster>-*<project>-*" also fits the roles and
		// policies the platform mints under a project's name, in either name
		// shape: "<cluster>-<slug>-*" and the dotted "<cluster>-*.<slug>-*".
		var minted []string

		for _, slug := range s.ACK.IAMRoleSlugs {
			minted = append(minted, s.roleARN(tagCluster+"-"+slug+"-*"), s.roleARN(tagCluster+"-*."+slug+"-*"),
				fmt.Sprintf("arn:%s:iam::*:policy/%s-%s-*", s.Partition, tagCluster, slug))
		}

		stmts = append(stmts, policy.Statement{
			Sid: "DenyPlatformMintedRoles", Effect: deny, Action: []string{"iam:*"}, Resource: minted,
			Arrays: policy.ArrayResource,
		})
	}

	stmts = append(stmts, s.denyBoundaryEdit(), noBoundaryDelete())

	return marshal(name, stmts)
}

// projectWorkload is the boundary of the roles a builder creates for a
// project's pods: data actions on the project's own keys and DynamoDB tables
// (by tag), buckets (by name prefix) and ECR repositories (by name), and no IAM
// at all, so the delegation chain ends here. SSM, Secrets Manager and SQS are
// not in it.
//
// The key actions include kms:DeriveSharedSecret for KEY_AGREEMENT keys, and
// the table actions are the item reads and writes of a store plus
// DescribeTable, never a table's creation, deletion or settings: a project's
// tables are made by the platform (the session stack, kernel D93 A).
func (s *Spec) projectWorkload() (string, error) {
	legacy := s.LegacyProjectNames

	return marshal(s.Names.ProjectWorkload, []policy.Statement{
		{
			Sid: "AllowKMSUseOwnProjectKeys", Effect: allow,
			Action: []string{
				"kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey",
				"kms:GenerateDataKeyWithoutPlaintext", "kms:GenerateDataKeyPair",
				"kms:GenerateDataKeyPairWithoutPlaintext", "kms:DescribeKey", "kms:Sign", "kms:Verify",
				"kms:GetPublicKey", "kms:DeriveSharedSecret",
			},
			Resource: star(), Condition: []policy.Condition{ownProject()},
		},
		{
			// One shared P-384 audit wrapping recipient per environment
			// (alias/shared/<env>/audit-wrapping; owner D-c, arch round CM)
			// serves the audit-seal roles of every project, so it cannot carry
			// the caller's project tag. A seal role (component=audit-seal) may
			// only agree a key and read its public half on a key marked as the
			// shared audit recipient, in its own account and cluster: no
			// Decrypt, Sign or any other use. Isolation between projects stays
			// per project: each keeps its own wraps table (project-tagged, see
			// below) and binds a wrap to its own data.
			Sid: "AllowKMSSharedAuditRecipient", Effect: allow,
			Action:   []string{"kms:DeriveSharedSecret", "kms:GetPublicKey", "kms:DescribeKey"},
			Resource: star(),
			Condition: []policy.Condition{
				cond(condStringEquals, "aws:PrincipalTag/"+tagNameComponent, componentAuditSeal),
				cond(condStringEquals, "aws:ResourceTag/"+tagNameSharedRecipient, sharedRecipientAudit),
				cond(condStringEquals, "aws:ResourceTag/cluster", tagCluster),
				cond(condStringEquals, "aws:ResourceAccount", "${aws:PrincipalAccount}"),
			},
		},
		{
			// DynamoDB evaluates aws:ResourceTag on a table for its item actions
			// (attribute-based access control), so the same project tag as the
			// keys scopes them. Tables only: no index or stream ARN. Scan is
			// for atoom's store/dynamodb, which lists a table by scanning it,
			// and UpdateItem for its conditional updates (atoom 0.13.0).
			Sid: "AllowDynamoDBOwnProjectTables", Effect: allow,
			Action: []string{
				"dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem",
				"dynamodb:Scan", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:TransactWriteItems", "dynamodb:DescribeTable",
			},
			Resource:  []string{fmt.Sprintf("arn:%s:dynamodb:*:*:table/*", s.Partition)},
			Condition: []policy.Condition{ownProject()},
		},
		{Sid: "AllowKMSRandom", Effect: allow, Action: []string{"kms:GenerateRandom"}, Resource: star()},
		{
			Sid: "AllowS3Objects", Effect: allow,
			Action: []string{
				"s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:PutObject", "s3:PutObjectTagging",
				"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
			},
			Resource: s.projectBuckets(legacy, true), Arrays: policy.ArrayResource,
		},
		{
			Sid: "AllowS3List", Effect: allow,
			Action:   []string{"s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:GetBucketLocation"},
			Resource: s.projectBuckets(legacy, false), Arrays: policy.ArrayResource,
		},
		{
			Sid: "AllowECRPullOwnRepos", Effect: allow,
			Action:   []string{"ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"},
			Resource: []string{fmt.Sprintf("arn:%s:ecr:*:*:repository/%s/*", s.Partition, tagProject)},
		},
		{Sid: "AllowECRToken", Effect: allow, Action: []string{"ecr:GetAuthorizationToken"}, Resource: star()},
		{Sid: "DenyIAM", Effect: deny, Action: []string{"iam:*"}, Resource: star()},
	})
}
