package boundary

import (
	"fmt"
	"strings"

	"github.com/truvity/aws-structure/policy"
)

// The two deployer boundaries of the edge installation. The edge installation
// boundary (edge.go) bounds the role of one installation at run time. Two
// other roles make what that role uses, and each has a boundary of its own:
//
//   - EdgeInstallationDeployer bounds the role the platform's edge
//     installation stack runs as, one per account: it makes the installation's
//     role (under the EdgeInstallation boundary and no other), its wrapping
//     key and its table.
//   - EdgeKeys bounds the role of one vendor's deployer that makes the
//     installation's per-site signing keys, one role per vendor.
//
// Both make resources the installation boundary then trusts by one tag,
// installation, so what they may stamp it on is the whole point: a value of
// the shape "<vendor>-edge-<customer>" and nothing else, set once at creation
// and never changed or removed. The boundaries say so on the request and not
// on the principal, and a Deny keeps the tag from being rewritten.
//
// A boundary limits only the role it is attached to. Who may assume either role
// and with which session tags, and who may edit either role, are decided by
// the role's trust policy and by the organization's own rules, which no
// boundary statement reaches.

// edgeInstallationLike is the shape of an installation tag value,
// "<vendor>-edge-<customer>", with a vendor and a customer of at least one
// character each. IAM has no character classes, so the value's alphabet
// ([a-z0-9-]) is not checked here; the value's length is (see
// installationTooLong).
const edgeInstallationLike = "?*-edge-?*"

// edgeInstallationMaxLength is the longest installation tag value: the same
// bound as the service's own installation flag.
const edgeInstallationMaxLength = 32

// tagVendor is the principal tag naming the vendor of an EdgeKeys role.
const tagVendor = "${aws:PrincipalTag/vendor}"

// installationTooLong is a StringLike pattern that a value over
// edgeInstallationMaxLength characters matches.
func installationTooLong() string {
	return strings.Repeat("?", edgeInstallationMaxLength+1) + "*"
}

// ownAccount is the condition that the resource is in the principal's account.
func ownAccount() policy.Condition {
	return cond(condStringEquals, "aws:ResourceAccount", "${aws:PrincipalAccount}")
}

// stampsInstallation is the condition of a request that creates something
// with the installation tag: the tag value is of the shape like and not over
// the length bound, and no tag key but the five of edgeProtectedTagKeys is set.
// The tag-key list is case-sensitive on purpose: a resource can only be
// created with exactly "installation", never "Installation", so no resource
// can carry two tags that a case-blind lookup could not tell apart.
func stampsInstallation(like string) []policy.Condition {
	return []policy.Condition{
		cond("StringLike", "aws:RequestTag/installation", like),
		cond(condStringNotLike, "aws:RequestTag/installation", installationTooLong()),
		cond("ForAllValues:StringEquals", "aws:TagKeys", edgeProtectedTagKeys...),
	}
}

// requestsInstallation is the condition of a request that creates something
// with an installation tag of the shape like, and nothing else: the length and
// the tag keys are for the statement that uses it to hold or for a Deny.
func requestsInstallation(like string) []policy.Condition {
	return []policy.Condition{cond("StringLike", "aws:RequestTag/installation", like)}
}

// carriesInstallation is the condition that the resource already carries an
// installation tag of the shape like.
func carriesInstallation(like string) policy.Condition {
	return cond("StringLike", "aws:ResourceTag/installation", like)
}

// retagInstallationDeny refuses a tag change that names the installation key
// on a resource that already has one, whatever the case of the key. A request
// to create a resource with tags is a tag request too, but the resource has no
// tag yet, so it is not refused.
func retagInstallationDeny(sid string, actions ...string) policy.Statement {
	return policy.Statement{
		Sid: sid, Effect: deny, Action: actions, Resource: star(),
		Condition: []policy.Condition{
			cond("Null", "aws:ResourceTag/installation", "false"),
			cond("ForAnyValue:StringEqualsIgnoreCase", "aws:TagKeys", "installation"),
		},
	}
}

// untagInstallationDeny refuses removing the installation tag, whatever the
// case of the key.
func untagInstallationDeny(sid string, actions ...string) policy.Statement {
	return policy.Statement{
		Sid: sid, Effect: deny, Action: actions, Resource: star(),
		Condition: []policy.Condition{cond("ForAnyValue:StringEqualsIgnoreCase", "aws:TagKeys", "installation")},
	}
}

// scheduleDeletion is the condition of retiring a key: the longest waiting
// period KMS allows, 30 days.
func scheduleDeletion() policy.Condition {
	return cond("NumericGreaterThanEquals", "kms:ScheduleKeyDeletionPendingWindowInDays", "30")
}

// edgeInstallationDeployer is the boundary of the role the edge installation
// stack runs as. It makes three things for an installation, each stamped with
// the installation tag at creation:
//
//   - the installation's role: iam:CreateRole only with the permissions
//     boundary Names.EdgeInstallation (the one boundary this one delegates),
//     under the name "<cluster>-<installation>.app-session" (the name is built
//     from the request tag, so the name and the tag cannot disagree), with no
//     path. After creation it may change the role's trust and policies and
//     delete it, and pass it to Pod Identity, only while the role carries an
//     installation tag; it may not change or remove the role's boundary;
//   - the wrapping key: kms:CreateKey with an installation tag, a P-384
//     key-agreement key, nothing else; its human alias
//     "alias/<vendor>/<customer>/edge/installation/wrapping"; and retiring it,
//     only with the full 30 day window. It may not use the key (no Sign,
//     Decrypt or DeriveSharedSecret) and may not cancel a deletion;
//   - the table "<cluster>-<installation>-session": dynamodb:CreateTable with
//     an installation tag, then its settings. No item action: it cannot read
//     what the service stores.
//
// It also associates the role with the installation's ServiceAccount (the
// Pod Identity association actions), which needs no tag: the role it may pass
// is the one it made.
//
// Tags. The value's length (32 at most) and the tag keys of a create or tag
// request (the five of edgeProtectedTagKeys, case-sensitive) are held by two
// Denies, DenyLongInstallation and DenyOtherTagKeys, because the document has
// no room to say it in each Allow; the keys boundary says it in its Allows. The
// installation tag is written once, with the resource, and the Denies refuse any later tag or untag that names it (in any case) on a resource that
// already has one, on a role, a key and a table alike. An existing key that has
// an alias cannot be tagged at all, so a key of another purpose cannot be
// claimed for an installation by stamping it: a key is tagged at creation,
// before it has an alias. A key with no alias and no tag is not protected by
// this boundary; the account's own rule that every key is tagged is.
//
// DynamoDB may not report a request's tag keys on CreateTable; the tag-key list
// then does not apply to that call, and the tag value and name still do.
func (s *Spec) edgeInstallationDeployer() (string, error) {
	name := s.Names.EdgeInstallationDeployer
	roleBoundary := cond("ArnLike", condPermissionsBoundary, s.DelegateARNs(name)...)
	newRole := s.roleARN("*-${aws:RequestTag/installation}.app-session")
	aRole := s.roleARN("*-edge-*.app-session")
	aTable := fmt.Sprintf("arn:%s:dynamodb:*:*:table/*-edge-*-session", s.Partition)
	newTable := fmt.Sprintf("arn:%s:dynamodb:*:*:table/*-${aws:RequestTag/installation}-session", s.Partition)
	key := fmt.Sprintf("arn:%s:kms:*:*:key/*", s.Partition)
	aliasWrapping := fmt.Sprintf("arn:%s:kms:*:*:alias/*/*/edge/installation/wrapping", s.Partition)
	own := carriesInstallation(edgeInstallationLike)
	stampActions := []string{
		actionCreateRole, "iam:TagRole", "kms:CreateKey", "kms:TagResource", "dynamodb:CreateTable", "dynamodb:TagResource",
	}

	return marshal(name, []policy.Statement{
		{
			Sid: "AllowCreateEdgeRole", Effect: allow, Action: []string{actionCreateRole}, Resource: []string{newRole},
			Condition: append([]policy.Condition{roleBoundary}, requestsInstallation(edgeInstallationLike)...),
		},
		{
			Sid: "AllowTagEdgeRoleAtCreate", Effect: allow, Action: []string{"iam:TagRole"}, Resource: []string{newRole},
			Condition: requestsInstallation(edgeInstallationLike),
		},
		{
			// Reads and changes of a role the deployer made, found by its name and its tag.
			// No boundary action and no untag.
			Sid: "AllowManageEdgeRole", Effect: allow,
			Action: []string{
				"iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
				"iam:ListRoleTags", "iam:ListInstanceProfilesForRole", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
				"iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:DeleteRole",
			},
			Resource: []string{aRole}, Condition: []policy.Condition{own},
		},
		{
			Sid: "AllowPassEdgeRole", Effect: allow, Action: []string{"iam:PassRole"}, Resource: []string{aRole},
			Condition: []policy.Condition{own, cond(condStringEquals, "iam:PassedToService", "pods.eks.amazonaws.com")},
		},
		{
			Sid: "AllowPodIdentityAssociations", Effect: allow,
			Action: []string{
				"eks:CreatePodIdentityAssociation", "eks:DeletePodIdentityAssociation", "eks:DescribePodIdentityAssociation",
				"eks:UpdatePodIdentityAssociation", "eks:ListPodIdentityAssociations",
			},
			Resource: []string{
				fmt.Sprintf("arn:%s:eks:*:*:cluster/*", s.Partition),
				fmt.Sprintf("arn:%s:eks:*:*:podidentityassociation/*/*", s.Partition),
			},
		},
		{
			// The wrapping key is an ECC P-384 key-agreement key: the service
			// agrees a key with it and never signs.
			Sid: "AllowCreateEdgeWrappingKey", Effect: allow, Action: []string{"kms:CreateKey"}, Resource: star(),
			Condition: append([]policy.Condition{
				cond(condStringEquals, "kms:KeySpec", "ECC_NIST_P384"),
				cond(condStringEquals, "kms:KeyUsage", "KEY_AGREEMENT"),
			}, requestsInstallation(edgeInstallationLike)...),
		},
		{
			Sid: "AllowTagEdgeKeyAtCreate", Effect: allow, Action: []string{"kms:TagResource"}, Resource: star(),
			Condition: append([]policy.Condition{ownAccount()}, requestsInstallation(edgeInstallationLike)...),
		},
		{
			Sid: "AllowEdgeWrappingAlias", Effect: allow,
			Action:   []string{"kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"},
			Resource: []string{aliasWrapping}, Condition: []policy.Condition{ownAccount()},
		},
		{
			// The alias actions also name the key; it must be one the deployer stamped.
			Sid: "AllowAliasOnEdgeKey", Effect: allow,
			Action:   []string{"kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"},
			Resource: []string{key}, Condition: []policy.Condition{ownAccount(), own},
		},
		{
			Sid: "AllowManageEdgeKey", Effect: allow,
			Action: []string{
				"kms:DescribeKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:UpdateKeyDescription",
				"kms:EnableKey", "kms:DisableKey",
			},
			Resource: []string{key}, Condition: []policy.Condition{ownAccount(), own},
		},
		{
			Sid: "AllowRetireEdgeKey", Effect: allow, Action: []string{"kms:ScheduleKeyDeletion"}, Resource: []string{key},
			Condition: []policy.Condition{ownAccount(), own, scheduleDeletion()},
		},
		{Sid: "AllowListAliases", Effect: allow, Action: []string{"kms:ListAliases"}, Resource: star()},
		{
			Sid: "AllowCreateEdgeTable", Effect: allow, Action: []string{"dynamodb:CreateTable", "dynamodb:TagResource"},
			Resource:  []string{newTable},
			Condition: append([]policy.Condition{ownAccount()}, requestsInstallation(edgeInstallationLike)...),
		},
		{
			// Settings and tags of a table, no item action.
			Sid: "AllowManageEdgeTable", Effect: allow,
			Action: []string{
				"dynamodb:Describe*", "dynamodb:ListTagsOfResource", "dynamodb:GetResourcePolicy", "dynamodb:UpdateTable",
				"dynamodb:UpdateContinuousBackups", "dynamodb:UpdateTimeToLive", "dynamodb:DeleteTable",
			},
			Resource: []string{aTable}, Condition: []policy.Condition{ownAccount(), own},
		},
		{
			// The tag value's length and the tag keys of a create or tag request, said
			// once here: the document has no room to say them in every Allow. A tag key
			// outside the five is refused case-sensitively, so Installation is refused.
			Sid: "DenyLongInstallation", Effect: deny, Action: stampActions, Resource: star(),
			Condition: []policy.Condition{cond("StringLike", "aws:RequestTag/installation", installationTooLong())},
		},
		{
			Sid: "DenyOtherTagKeys", Effect: deny, Action: stampActions, Resource: star(),
			Condition: []policy.Condition{cond("ForAnyValue:StringNotEquals", "aws:TagKeys", edgeProtectedTagKeys...)},
		},
		retagInstallationDeny("DenyRetagInstallation", "iam:TagRole", "kms:TagResource", "dynamodb:TagResource"),
		untagInstallationDeny("DenyUntagInstallation", "iam:UntagRole", "kms:UntagResource", "dynamodb:UntagResource"),
		{
			// A key that has any alias is another purpose's key: refuse stamping it.
			Sid: "DenyTagAliasedKey", Effect: deny, Action: []string{"kms:TagResource"}, Resource: star(),
			Condition: []policy.Condition{cond("ForAnyValue:StringLike", "kms:ResourceAliases", "alias/*")},
		},
		{
			// A role under a path is not an installation's role: "/edge-keys/" is the
			// path of the vendor deployers' roles.
			Sid: "DenyRoleWithPath", Effect: deny, Action: []string{actionCreateRole}, Resource: []string{s.roleARN("*/*")},
		},
		{
			Sid: "DenySessionTagsOnProtectedKeys", Effect: deny, Action: []string{"sts:TagSession"}, Resource: star(),
			Condition: []policy.Condition{cond("ForAnyValue:StringEqualsIgnoreCase", "aws:TagKeys", edgeProtectedTagKeys...)},
		},
		{
			// Stated outright, as the edge installation boundary states DenyIAM: no
			// Allow reaches a boundary or a policy, and none may be added to.
			Sid: "DenyBoundaryChange", Effect: deny, Resource: star(),
			Action: []string{
				"iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary", "iam:CreatePolicyVersion",
				"iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion",
			},
		},
	})
}

// edgeKeys is the boundary of the role of one vendor's deployer that makes the
// per-site signing keys of the vendor's installations. One document serves
// every vendor: the vendor is the role's own tag, vendor, so the boundary
// pins "alias/<vendor>/..." and "<vendor>-edge-..." from it and a second
// vendor needs no second document. The role's own policy names the vendor
// literally as well: a mistake in the tag or in the policy then empties the
// permission (the effective permission is the intersection) instead of
// widening it. The vendor tag is the role's alone: the trust policy must not
// let a session set it, and nothing else may change it.
//
// It allows, for the vendor "<v>":
//
//   - kms:CreateKey for an ECC P-256 signing key, only with an installation
//     tag of the shape "<v>-edge-<customer>" (at most 32 characters) and no
//     tag key but the five of the installation boundary, matched case
//     sensitively (so no key can carry "installation" and "Installation");
//   - kms:TagResource only with the same request tag. IAM cannot tell the tag
//     call a CreateKey with tags makes from a later one, so the Denies below
//     do: a key that has an installation tag is never re-tagged or untagged,
//     and a key with an alias outside the vendor's own session aliases is never
//     tagged or aliased;
//   - kms:CreateAlias, UpdateAlias and DeleteAlias only on
//     "alias/<v>/<customer>/edge/session/...", never the installation's own
//     wrapping alias ("alias/<v>/<customer>/edge/installation/wrapping");
//   - reads, DisableKey and EnableKey on keys that carry the vendor's
//     installation tag, and kms:ScheduleKeyDeletion on them only with the full
//     30 day window. Never kms:CancelKeyDeletion.
//
// The Denies compare tag keys without regard to case, because IAM does; the
// Allows compare them case-sensitively, so the two cannot disagree on the
// spelling of a key.
//
// The vendor tag must be non-empty, must not contain "-edge-" or "/" (a vendor
// named "a" would otherwise reach the installations of a vendor named
// "a-edge-b", and the alias of "a/b"), and the principal must have it, or no
// statement allows anything.
//
// What the boundary leaves to others, and says so: a key that has no alias and
// no installation tag (not one of the vendor's) can be claimed by a tag and an
// alias of the vendor's own space, because the tag call of a create cannot be
// told from the same call on such a key. The account's rule that every key is
// tagged at creation closes it.
func (s *Spec) edgeKeys() (string, error) {
	vendorLike := tagVendor + "-edge-?*"
	vendor := []policy.Condition{
		cond("StringLike", "aws:PrincipalTag/vendor", "?*"),
		cond(condStringNotLike, "aws:PrincipalTag/vendor", "*-edge-*", "*/*"),
	}
	withVendor := func(c ...policy.Condition) []policy.Condition {
		return append(append([]policy.Condition{}, vendor...), c...)
	}
	key := fmt.Sprintf("arn:%s:kms:*:*:key/*", s.Partition)
	alias := fmt.Sprintf("arn:%s:kms:*:*:alias/%s/*/edge/session/*", s.Partition, tagVendor)
	own := carriesInstallation(vendorLike)
	notSessionAlias := cond("ForAnyValue:StringNotLike", "kms:ResourceAliases", "alias/"+tagVendor+"/*/edge/session/*")

	return marshal(s.Names.EdgeKeys, []policy.Statement{
		{
			Sid: "AllowCreateEdgeSigningKey", Effect: allow, Action: []string{"kms:CreateKey"}, Resource: star(),
			Condition: withVendor(append([]policy.Condition{
				cond(condStringEquals, "kms:KeySpec", "ECC_NIST_P256"),
				cond(condStringEquals, "kms:KeyUsage", "SIGN_VERIFY"),
			}, stampsInstallation(vendorLike)...)...),
		},
		{
			Sid: "AllowTagEdgeKeyAtCreate", Effect: allow, Action: []string{"kms:TagResource"}, Resource: star(),
			Condition: withVendor(append([]policy.Condition{ownAccount()}, stampsInstallation(vendorLike)...)...),
		},
		{
			Sid: "AllowEdgeSessionAliases", Effect: allow,
			Action:   []string{"kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"},
			Resource: []string{alias, key}, Condition: withVendor(ownAccount()),
		},
		{
			Sid: "AllowManageEdgeSigningKeys", Effect: allow,
			Action:   []string{"kms:DescribeKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:EnableKey", "kms:DisableKey"},
			Resource: []string{key}, Condition: withVendor(ownAccount(), own),
		},
		{
			Sid: "AllowRetireEdgeSigningKeys", Effect: allow, Action: []string{"kms:ScheduleKeyDeletion"}, Resource: []string{key},
			Condition: withVendor(ownAccount(), own, scheduleDeletion()),
		},
		{Sid: "AllowListAliases", Effect: allow, Action: []string{"kms:ListAliases"}, Resource: star()},
		retagInstallationDeny("DenyRetagInstallation", "kms:TagResource"),
		untagInstallationDeny("DenyUntagInstallation", "kms:UntagResource"),
		{
			// A key already aliased outside the vendor's session aliases is not the
			// vendor's to tag or to alias. A key with no alias has none to be outside.
			Sid: "DenyTagOrAliasOutsideSessionAliases", Effect: deny, Action: []string{"kms:TagResource", "kms:CreateAlias"},
			Resource: star(), Condition: []policy.Condition{notSessionAlias},
		},
		{Sid: "DenyCancelKeyDeletion", Effect: deny, Action: []string{"kms:CancelKeyDeletion"}, Resource: star()},
		{Sid: "DenyIAM", Effect: deny, Action: []string{"iam:*"}, Resource: star()},
		{
			Sid: "DenySessionTagsOnProtectedKeys", Effect: deny, Action: []string{"sts:TagSession"}, Resource: star(),
			Condition: []policy.Condition{
				cond("ForAnyValue:StringEqualsIgnoreCase", "aws:TagKeys", append([]string{"vendor"}, edgeProtectedTagKeys...)...),
			},
		},
	})
}
