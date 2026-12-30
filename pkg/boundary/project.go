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
	// tagNameCustodyPair marks the two keys of a custody key pair that the
	// platform makes for many workloads of one account; custodyPairValue is
	// the mark.
	tagNameCustodyPair = "custody-pair"
	custodyPairValue   = "true"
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

// projectTables returns the DynamoDB table ARN pattern a builder may name:
// "<cluster>-<project>-*", in the final form only (no project has had a table
// under a legacy name), so the transition form adds nothing here.
func (s *Spec) projectTables() []string {
	return []string{fmt.Sprintf("arn:%s:dynamodb:*:*:table/%s-%s-*", s.Partition, tagCluster, tagProject)}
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
// what it allows; what it does not: object-level S3, SSM, DynamoDB items and
// the deletion of a table, SQS, users, instance profiles, OIDC providers, key
// policies and grants, and retiring a key. DynamoDB table administration is in
// (the first user is haven's ACK Tables); SQS is left out because no project
// uses it yet (add a reviewed statement with the first user). The policy size
// limit is 6,144 characters, and the transition form is within a dozen of it:
// a new statement needs room made first (see AllowManageOwnRole, AllowRead and
// DenyKeyRetireBoundaryDelete, which each hold what were separate statements).
func (s *Spec) builder(name string, legacy bool) (string, error) {
	roles := s.projectRoles(legacy)
	policies := s.projectPolicies(legacy)
	workload := cond("ArnLike", condPermissionsBoundary, s.DelegateARNs(name)...)
	own := ownProject()

	stmts := []policy.Statement{
		{
			// The account-wide reads the controllers' Describe and List calls need:
			// IAM, the bucket list and the key and alias lists. DescribeTable is
			// here because the controller reads a table before it creates it: a
			// table that does not exist has no tag, so a rule on the resource tag
			// refuses that first read and the table is never made. It returns a
			// table's settings, never an item.
			Sid: "AllowRead", Effect: allow,
			Action: []string{
				"iam:Get*", "iam:List*", "s3:ListAllMyBuckets", "kms:ListAliases", "kms:ListKeys", "dynamodb:DescribeTable",
			},
			Resource: star(),
		},
		{
			Sid: "AllowCreateRole", Effect: allow, Action: []string{actionCreateRole}, Resource: roles,
			Arrays: policy.ArrayResource,
			Condition: []policy.Condition{
				workload,
				cond(condStringEquals, "aws:RequestTag/project", tagProject),
				cond(condStringEquals, "aws:RequestTag/cluster", tagCluster),
			},
		},
		{
			// Attach and detach are held to the project's own policies by
			// iam:PolicyARN, and setting a boundary to the delegated one by
			// iam:PermissionsBoundary. Each key is absent from the other actions, so
			// the IfExists form leaves those to the role's tag alone: one statement,
			// the size of one resource list, instead of three.
			Sid: "AllowManageOwnRole", Effect: allow,
			Action: []string{
				"iam:UpdateRole", "iam:UpdateRoleDescription", "iam:UpdateAssumeRolePolicy", "iam:DeleteRole",
				"iam:TagRole", "iam:UntagRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
				"iam:AttachRolePolicy", "iam:DetachRolePolicy", actionPutRoleBoundary,
			},
			Resource: roles, Arrays: policy.ArrayResource,
			Condition: []policy.Condition{
				own, condList("ArnLikeIfExists", "iam:PolicyARN", policies),
				cond("ArnLikeIfExists", condPermissionsBoundary, s.DelegateARNs(name)...),
			},
		},
		{
			Sid: "AllowOwnPolicy", Effect: allow,
			Action: []string{
				"iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
				"iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
			},
			Resource: policies, Arrays: policy.ArrayResource,
		},
		{
			Sid: "AllowPassOwnRole", Effect: allow, Action: []string{"iam:PassRole"}, Resource: roles,
			Arrays: policy.ArrayResource, Condition: []policy.Condition{passedToPods()},
		},
		s.podIdentityStatement(tagCluster, "*"),
		{
			Sid: "AllowBucketAdmin", Effect: allow,
			Action: []string{
				"s3:CreateBucket", "s3:ListBucket", "s3:GetBucket*", "s3:PutBucket*", "s3:DeleteBucket*",
				"s3:Get*Configuration", "s3:Put*Configuration",
			},
			Resource: s.projectBuckets(legacy, false),
		},
		{
			// A key has no tag before it exists, so creation is conditioned on the
			// request tag. CreateKey with Tags is also authorized as
			// kms:TagResource on that key, so it is allowed here too, under the
			// same request tag. A key of another project is never retagged: where
			// AWS gives a project tag of the key, it must be the builder's own.
			// The condition is IfExists and not "the key has no project tag":
			// that form refused CreateKey itself. A deny on untagged keys
			// is not possible here: AWS authorizes that TagResource against the
			// new, still untagged key. Keeping an untagged key from being
			// claimed is the account owner's rule: every customer-managed key
			// carries a project tag.
			Sid: "AllowCreateKey", Effect: allow, Action: []string{"kms:CreateKey", "kms:TagResource"}, Resource: star(),
			Condition: []policy.Condition{
				cond(condStringEquals, "aws:RequestTag/project", tagProject),
				cond("StringEqualsIfExists", "aws:ResourceTag/project", tagProject),
			},
		},
		{
			Sid: "AllowManageOwnKey", Effect: allow,
			Action: []string{
				"kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags",
				"kms:ListKeyPolicies", "kms:TagResource", "kms:UntagResource", "kms:UpdateKeyDescription",
				"kms:EnableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation", "kms:*Alias",
			},
			Resource: star(), Condition: []policy.Condition{own},
		},
		{
			Sid: "AllowOwnAlias", Effect: allow, Action: []string{"kms:*Alias"},
			Resource: []string{fmt.Sprintf("arn:%s:kms:*:*:alias/%s-%s-*", s.Partition, tagCluster, tagProject)},
		},
		{
			// Tables are created tagged for the project (a table has no tag before
			// it exists, so creation is conditioned on the request tag; CreateTable
			// with Tags is also authorized as dynamodb:TagResource) and managed
			// while they carry the builder's project tag. Settings and tags only:
			// no item action, no DeleteTable (a project's tables are retained, not
			// deleted by the controller) and no replica, stream or backup action.
			// Describe* is the controller's read set (table, continuous backups,
			// time to live, Kinesis destinations); the other Describe actions
			// belong to resources this pattern does not name. GetResourcePolicy
			// is read on every reconcile (the controller's read path tolerates
			// only PolicyNotFound); Put/DeleteResourcePolicy stay out.
			Sid: "AllowCreateOwnTable", Effect: allow, Action: []string{"dynamodb:CreateTable", "dynamodb:TagResource"},
			Resource:  s.projectTables(),
			Condition: []policy.Condition{cond(condStringEquals, "aws:RequestTag/project", tagProject)},
		},
		{
			Sid: "AllowManageOwnTable", Effect: allow,
			Action: []string{
				"dynamodb:Describe*", "dynamodb:ListTagsOfResource", "dynamodb:GetResourcePolicy", "dynamodb:UpdateTable",
				"dynamodb:UpdateContinuousBackups", "dynamodb:UpdateTimeToLive", "dynamodb:TagResource", "dynamodb:UntagResource",
			},
			Resource: s.projectTables(), Condition: []policy.Condition{own},
		},

		// Guards. The Denies on create and tag compare values (setting the
		// builder's own value is fine); the Deny on untag forbids removing either key.
		{
			Sid: "DenyRetagProject", Effect: deny, Action: []string{"iam:TagRole", actionCreateRole},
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
			Sid: "DenyUntagOwnTags", Effect: deny, Action: []string{"iam:UntagRole"}, Resource: star(),
			Condition: []policy.Condition{cond("ForAnyValue:StringEquals", "aws:TagKeys", "project", "cluster")},
		},
		{
			// A tag key of the edge installation boundary's access decision: the
			// installation tag on a key, a table or any other resource decides
			// what an edge installation's role may use, so a builder may not
			// set it, anywhere, at creation or later, nor remove it. ForAnyValue
			// over tag keys is false for a request that names none, so a
			// request without tags, or with only project or cluster, is
			// untouched. component is already guarded by value (DenyAuditSeal)
			// and project and cluster are the builder's own. IAM matches a tag key
			// without regard to case, so the operator does too: Installation=x is
			// the same tag.
			Sid: "DenyInstallTag", Effect: deny, Action: []string{"*"}, Resource: star(),
			Condition: []policy.Condition{
				{Operator: "ForAnyValue:StringEqualsIgnoreCase", Key: "aws:TagKeys", Values: []string{"installation"}, Array: true},
			},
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
			Sid: "DenyMintedRoles", Effect: deny, Action: []string{"iam:*"}, Resource: minted,
			Arrays: policy.ArrayResource,
		})
	}

	// One Deny for the two guards that have no condition: retiring a key, and
	// removing a role's or a user's boundary (NoBoundaryDelete elsewhere).
	del := noBoundaryDelete()
	del.Sid = "DenyKeyRetireBoundaryDelete"
	del.Action = append([]string{"kms:ScheduleKeyDeletion", "kms:DisableKey"}, del.Action...)

	stmts = append(stmts, s.denyBoundaryEdit(), del)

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
			// A custody key pair (a symmetric key and a key-agreement key) that
			// many workloads of one account share cannot carry the caller's
			// project tag. A key marked custody-pair=true may be used to open
			// and to make data key pairs, and to agree a key, in the caller's
			// own account: no Encrypt or Sign, and a plaintext data key only with
			// Spec.CustodyPairDataKeys. The boundary only admits: the key's own policy must name each role (and pin
			// its encryption context), and nothing here keeps one workload from
			// another. A builder can mark only its own project's key
			// (AllowCreateKey), which opens that key and no other.
			Sid: "AllowKMSSharedCustodyPair", Effect: allow,
			Action:   s.custodyPairActions(),
			Resource: star(),
			Condition: []policy.Condition{
				cond(condStringEquals, "aws:ResourceTag/"+tagNameCustodyPair, custodyPairValue),
				cond(condStringEquals, "aws:ResourceAccount", "${aws:PrincipalAccount}"),
			},
		},
		{
			// DynamoDB evaluates aws:ResourceTag on a table for its item actions
			// (attribute-based access control), so the same project tag as the
			// keys scopes them. Tables only: no index or stream ARN. Scan is
			// for atoom's store/dynamodb, which lists a table by scanning it,
			// and UpdateItem for its conditional updates (atoom 0.13.0).
			// ConditionCheckItem lets a TransactWriteItems carry a ConditionCheck
			// element: without it the whole transaction is denied.
			Sid: "AllowDynamoDBOwnProjectTables", Effect: allow,
			Action: []string{
				"dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem",
				"dynamodb:Scan", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem", "dynamodb:DeleteItem", "dynamodb:TransactWriteItems", "dynamodb:DescribeTable",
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

// custodyPairActions are what a workload may do on a shared custody key.
func (s *Spec) custodyPairActions() []string {
	actions := []string{
		"kms:Decrypt", "kms:GenerateDataKeyPairWithoutPlaintext",
		"kms:DeriveSharedSecret", "kms:GetPublicKey", "kms:DescribeKey",
	}
	if s.CustodyPairDataKeys {
		actions = append(actions, "kms:GenerateDataKey")
	}

	return actions
}
