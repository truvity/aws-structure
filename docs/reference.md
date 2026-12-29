# Reference

`pkg/registry`. Every key below is strict: an unknown key anywhere is an
error. Types are in `pkg/registry/types.go`; refusals in
`pkg/registry/validate.go`.

## Loading

- `registry.Parse(data []byte) (*Registry, error)` — parse and validate.
- `registry.Load(fsys fs.FS, name string) (*Registry, error)` — read a file
  (typically from an `embed.FS`), then `Parse`.
- `(*Registry).Validate() error` — every problem, joined.

## The file

| Key | Meaning |
| --- | --- |
| `organization` | `id` (`o-...`), `root_id` (`r-...`), `management_account` (an account name). `manage: true` is refused in v1 |
| `ous[]` | `name`, `parent` (empty is the root), `id` (adopted OU), `scps[]`, `reason` (required) |
| `accounts[]` | `name`, `id` (12 digits, once it exists), `email`, `ou` (required; `root` for an account directly under the organization root), `scps[]`, `tags`, `baseline_exempt` (a reason), `closed` (true: the account was closed and AWS keeps it SUSPENDED until it is purged) |
| `scp_enforcement` | `dormant` (default); `enforced` is refused in v1 |
| `scps[]` | `name`, `description`, `document` (JSON, at most 5120 bytes) |
| `identity_center` | `instance_arn`, `identity_store_id`, `groups[]`, `permission_sets[]`, `assignments[]`, `break_glass` |
| `identity_center.groups[]` | `name`, `source` (`manual` default, or `sync` for an externally filled group) |
| `identity_center.permission_sets[]` | `name`, `description`, `session_duration` (`PT8H`), `managed_policies[]`, `inline_policy` (JSON, at most 10240 bytes), `includes[]` (no cycles) |
| `identity_center.assignments[]` | `principal`, `principal_type` (`group` default, or `user`), `permission_set`, `accounts[]` and/or `ous[]` (at least one) |
| `identity_center.break_glass` | `principal`, `principal_type` (`group` default, or `user`), `permission_set`: the way back into every account. Both must be declared. The preflight refuses a registry without it, or with an account no assignment of it reaches |
| `waivers[]` | `guard` (`scp-on-management`), `target` (an OU or account name, or `root`), `reason` and `exit_condition` (both required), `expires` (`YYYY-MM-DD`, optional; the last day it counts). One waiver per guard and target |
| `baseline` | `password_policy`, `ebs_default_encryption` (needs `regions`), `regions[]`, `access_analyzer`, `auditor_role` (`name`, `trusted_account`), `boundaries[]` (`name`, `document`) |

See [safety.md](safety.md) for what each refusal protects against.

## `pkg/preflight`

The guard to run before an apply. Pure functions over the registry and the
steps of a `pulumi preview`; `Run` wires them to an automation-API stack.

```go
findings, err := preflight.Run(ctx, stack, preflight.Opts{
	Registry:   reg,                                   // loaded, validated
	BreakGlass: &preflight.BreakGlassAssignment{       // optional: the plan half of the guard
		PermissionSetARN: bgSetARN, PrincipalID: bgGroupID,
	},
})
if err != nil {
	return err // the preview failed
}
if err := preflight.Err(findings); err != nil {
	return err // refuse the apply
}
```

Without the automation API, write the events with
`pulumi preview --event-log events.jsonl` and judge them with
`preflight.Check(preflight.StepsFromEvents(preflight.ReadEventLog(f)), opts)`.

| Guard | Refuses |
| --- | --- |
| `irreplaceable` | a replace (`replace`, `create-replacement`, `delete-replaced`, ...) or a delete of an `Account`, `OrganizationalUnit`, `PermissionSet` or `Organization` |
| `break-glass` (plan) | a delete or replace of an `AccountAssignment` whose `permissionSetArn` and `principalId` are the break-glass ones |
| `break-glass` (registry) | no `identity_center.break_glass`, or an account that no assignment of it reaches, directly or through an OU at any depth |
| `scp-on-management` (plan) | a `PolicyAttachment` created, updated or replaced onto the root, the management account or an OU above it (`ProtectedTargets`: those with an id in the registry) without a waiver for that target |
| `scp-on-management` (registry) | `scps` on the management account or an OU above it without a waiver |
| `waiver-expired` | a waiver past its `expires` day, or one for a target that carries no policy or is not above the management account (a `root` waiver only applies to plans) |

`Lockout(reg, now)`, `Plan(steps, PlanOpts)`, `ProtectedTargets(reg)` and
`Waived(reg, now)` are the parts; `Check` runs both halves. When the
break-glass assignment is declared by `sso.DeployBreakGlass`, use
`LockoutWith(reg, now, &BreakGlassBuilder{Skip: skip})` or
`Opts.BreakGlassBuilder`.
## `pkg/drift`

A read-only read of the organization and Identity Center, compared with the
registry, and the access-roles map. Every AWS call is a List or Describe.

```go
live, err := drift.Read(ctx, drift.Clients{
	Organizations: organizations.NewFromConfig(mgmtCfg),
	SSOAdmin:      ssoadmin.NewFromConfig(idcCfg), // the instance's region
	IdentityStore: identitystore.NewFromConfig(idcCfg),
	InstanceARN:   reg.IdentityCenter.InstanceARN,
	IdentityStoreID: reg.IdentityCenter.IdentityStoreID,
})
for _, f := range drift.Compare(reg, live) {
	fmt.Println(f) // "<kind> <what> <subject>: <detail>"
}
```

| Kind | Meaning |
| --- | --- |
| `unmanaged` | in AWS, not in the registry: an account, OU, permission set or assignment made by hand, or a service control policy attached while the registry is dormant (AWS's own `FullAWSAccess` excepted) |
| `missing` | in the registry, not in AWS: an id that is gone, a permission set or assignment not there, or an account or OU without an id not yet created |
| `moved` | an account or OU under a different parent than declared |
| `edited` | an OU's name or an account's email differs, or an account declared `closed` is active again |
| `unrecorded-id` | it exists (an OU by name and parent, an account by email), but the registry has no id for it yet |
| `not-active` | a declared account that is suspended or closed and not declared `closed` |

Accounts are matched by id, or by email when the registry has none. OUs by id,
or by name under their parent. Assignments are compared by account, permission
set, principal type and principal name, and only in managed accounts.

`drift.AccessRoles(ctx, accounts, clientFor)` lists, per account (name to id),
the roles Identity Center provisioned (`/aws-reserved/sso.amazonaws.com/`,
`AWSReservedSSO_<set>_<suffix>`) through the IAM client `clientFor` returns for
that account. `drift.RenderAccessRoles(set, header)` writes them as YAML:

```yaml
accounts:
  <account>:
    account_id: "<id>"
    roles:
      <permission set>:
        permission_set: <permission set>
        role_name: AWSReservedSSO_<set>_<suffix>
        role_arn: <the ARN, with its path>
        role_arn_pathless: <the ARN without the path>
```

## `pkg/engine/baseline`

`truvity:aws-structure:AccountBaseline` deploys the baseline controls of one
account from a `registry.Baseline`. One component per account.

```go
b, err := baseline.New(ctx, "baseline-"+account, &baseline.Args{
	Account:         account,
	Baseline:        registry.Baseline{EBSDefaultEncryption: true, Regions: []string{"region-a"}, AccessAnalyzer: true},
	AnalyzerRegions: []string{"region-a", "region-b"}, // empty: Baseline.Regions
	Providers:       providersByRegion,                // this account's provider per region
	Names:           func(c baseline.Child) string { /* the names your stack already uses */ },
	LegacyTopLevel:  true,                             // adopting resources created without a parent
})
```

Children (all registered under the component, each with the provider of its
region, none protected):

| Child | Type | Default name | Created when |
| --- | --- | --- | --- |
| EBS default encryption | `aws:ebs/encryptionByDefault:EncryptionByDefault` | `<c>-ebs-<region>` | `Baseline.EBSDefaultEncryption`, one per `Baseline.Regions` |
| Access Analyzer | `aws:accessanalyzer/analyzer:Analyzer` | `<c>-analyzer-<region>` | `Baseline.AccessAnalyzer`, one per `AnalyzerRegions` (or `Baseline.Regions`); analyzer name `account-analyzer`, type `ACCOUNT` |

`Names` receives a `Child{Component, Kind, Account, Region}`; the names it
returns are part of the URNs and must be unique. With `LegacyTopLevel` every
child carries one alias with `noParent`, the same type and the name `Names`
gives it, so adopting existing resources is not a replace.

Refused before anything is registered, all reported at once: no `Account`; no
provider for a region the component needs; an empty or repeated region; EBS
encryption without regions; a naming hook returning an empty or repeated name;
and `Baseline.PasswordPolicy`, `AuditorRole` or `Boundaries`, which this
component does not implement (refused by name rather than ignored): they belong
to `pkg/engine/iam`.

## `pkg/cdkbootstrap`, `pkg/engine/cdkbootstrap`

The CDK bootstrap of an AWS CDK app, owned by the organization rather than by the app. One bootstrap per CDK app,
keyed by the app's **qualifier** (the one it sets in `DefaultStackSynthesizer`): the roles and buckets are named
`cdk-<qualifier>-*`, so two apps in one account and region share nothing, and each bootstrap's roles carry that
app's deploy boundary alone.

**The template.** `pkg/cdkbootstrap/template/bootstrap-template.yaml` is the file the `aws-cdk` npm package ships,
byte for byte, with the package's LICENSE and NOTICE (Apache License, Version 2.0). `template/VERSION` is the
release, tracked by Renovate (`renovate.json`, a regex manager; the pull request is not automerged), and
`template/PROVENANCE` records the tarball URL, its sha512 integrity and the sha256 of the template. A bump of
`VERSION` fails `TestVendoredTemplateMatchesProvenance` until `hack/update-cdk-bootstrap.sh` has fetched that
release (it checks the tarball against the registry's integrity hash first); read the diff of the template, it is
the stack deployed to every bootstrapped account.

**The transformation.** CDK's template applies its `InputPermissionsBoundary` parameter to the CloudFormation
execution role alone; the file and image publishing, lookup and deployment action roles get none, and an account
whose admin boundary refuses a role created without a boundary cannot be bootstrapped. `cdkbootstrap.Transform`
copies the execution role's `PermissionsBoundary` (a condition on the parameter, so a stack with no boundary is
still valid) onto every `AWS::IAM::Role` and `AWS::IAM::User` that has none, and returns JSON; `Render` does it to
the vendored template. It reads YAML with the short-form functions (`!Ref`, `!Sub`, `!If`, `!GetAtt`, ...) as well
as the long form, and refuses a template whose execution role or its boundary is missing. The tests hold the output
against the upstream template (the only difference is `PermissionsBoundary` on four roles) and against a reviewed
template (`pkg/cdkbootstrap/testdata/reference.json`) that a CDK `CfnInclude` of the same release produced.

**The description.** `cdkbootstrap.Bootstrap`, and `boundary.Spec.CDKBootstraps []cdkbootstrap.Bootstrap`:

| Field | Rule |
| --- | --- |
| `Qualifier` | 1 to 10 lowercase letters and digits (CDK's rule) |
| `DeployBoundary` | a boundary of the `Spec` (a built-in, a `Hierarchy` entry or an `Extra`; normally an `Extra` with `Delegates`, so the roles the stack creates are bounded by the app's runtime boundary), rendered in every account of the bootstrap. Passed to the stack as `InputPermissionsBoundary`, so every role of the bootstrap carries it |
| `Accounts`, `Regions` | required; account names, regions |
| `ExecutionPolicies` | policy ARNs of the execution role; empty is `AdministratorAccess` of the fleet's partition, which `DeployBoundary` caps |
| `TrustedAccounts` | account ids whose CDK CLI may deploy through the bootstrap; empty is the account alone |

`boundary.Spec.Validate` refuses a qualifier in the wrong shape, two bootstraps of one (qualifier, account, region),
and a `DeployBoundary` that is not a boundary of the Spec. The documents `Policies` renders do not change.

**The deployment.** `truvity:aws-structure:CDKBootstrap` creates one `aws:cloudformation/stack:Stack`, named
`CDKToolkit-<qualifier>` in the account, with `CAPABILITY_NAMED_IAM` and the parameters `Qualifier`,
`InputPermissionsBoundary`, `CloudFormationExecutionPolicies` and `TrustedAccounts`. The child is named `<c>-stack`
(`Names` overrides it). The caller passes the provider and `DependsOn`, since the boundary policy must exist before
the stack creates a role under it. `Fleet.CDKBootstraps(ctx, logger, CDKBootstrapsArgs{Bootstraps})` does it for a
fleet: one component `cdkbootstrap-<qualifier>-<account>-<region>` per bootstrap, account and region, one provider
`cdkbootstrap-<account>-<region>` per account and region, each stack depending on the account's `AccountIAM`. Run
`Fleet.IAM` first (`Fleet.IAMComponent(account)`); an account that is not a member of the fleet is refused.

Deleting the stack deletes the roles and keeps the staging bucket and the container repository (CDK retains them):
remove the bucket before bootstrapping the qualifier again in that account.

## `pkg/engine/iam`

`truvity:aws-structure:AccountIAM` deploys the IAM controls of one account:
the password policy, boundary policies and an auditor role. One component per
account. It is separate from `AccountBaseline` because IAM is global to the
account (one provider, no regions) while the baseline is per region, and
because an estate may deploy the two from different stacks, where one
component cannot span both.

```go
policy := registry.ISO27001PasswordPolicy() // or your own registry.PasswordPolicy

c, err := iam.New(ctx, "iam-"+account, &iam.Args{
	Account:        account,
	PasswordPolicy: &policy,
	Boundaries:     []registry.Boundary{{Name: "boundary-a", Document: docA}},
	AuditorRole: &iam.AuditorRole{
		Name:                "auditor",
		TrustedPrincipal:    principalARN, // who may assume it
		ExternalID:          externalID,   // optional
		ManagedPolicies:     []string{managedARN},
		Policy:              &iam.Policy{Name: "AuditorExtra", Document: doc}, // optional
		PermissionsBoundary: boundaryARN,
	},
	Provider:         provider,         // this account's provider
	BoundaryProvider: boundaryProvider, // optional: nil means Provider
	Names:            func(c iam.Child) string { /* the names your stack already uses */ },
	LegacyTopLevel:   true,             // adopting resources created without a parent
})
```

The component carries no policy document, ARN or account id of its own: every
one is a caller input. `registry.ISO27001PasswordPolicy()` is a preset of the
policy an ISO 27001 audit expects (length 14, 90 days, 24 remembered, every
character class). Each of `PasswordPolicy`, `Boundaries` and
`AuditorRole` is optional.

Children (all registered under the component, none protected):

| Child | Type | Default name | Created when |
| --- | --- | --- | --- |
| Password policy | `aws:iam/accountPasswordPolicy:AccountPasswordPolicy` | `<c>-password-policy` | `PasswordPolicy` set; users may change their own password |
| Boundary | `aws:iam/policy:Policy` | `<c>-boundary-<name>` | one per `Boundaries` entry, created with `BoundaryProvider` |
| Auditor policy | `aws:iam/policy:Policy` | `<c>-auditor-policy` | `AuditorRole.Policy` set |
| Auditor role | `aws:iam/role:Role` | `<c>-auditor-role` | `AuditorRole` set; trust policy names `TrustedPrincipal` and, when set, `sts:ExternalId` |
| Managed attachment | `aws:iam/rolePolicyAttachment:RolePolicyAttachment` | `<c>-auditor-managed-<last element of the ARN>` | one per `AuditorRole.ManagedPolicies` |
| Policy attachment | `aws:iam/rolePolicyAttachment:RolePolicyAttachment` | `<c>-auditor-policy-attachment` | `AuditorRole.Policy` set |

`Names` receives a `Child{Component, Kind, Account, Name}`; `Name` is the
boundary name, the policy name, the role name or the managed-policy ARN,
depending on `Kind`. The names it returns are part of the URNs and must be
unique. With `LegacyTopLevel` every child carries one alias with `noParent`, the
same type and the name `Names` gives it, so adopting existing resources is not
a replace.

`AuditorRole` is not `registry.AuditorRole`: that one names an account of the
organization, while the principal of an auditor is often an outside party and
needs an ARN, an external id and policies the registry cannot carry.

Refused before anything is registered, all reported at once: no `Account` or
`Provider`; a password policy outside minimum length 8..128, age 0..1095 days
or reuse 0..24; a boundary without a name, with a repeated name or with a
document that is not JSON; an auditor role without a name, trusted principal or
permissions boundary, with an empty or repeated managed policy, or with a
policy lacking a name or a JSON document; and a naming hook returning an empty
or repeated name.

## `pkg/engine/trail`

`truvity:aws-structure:AccountTrail` deploys the audit trail of one account:
a KMS key, the trail bucket with its access-log and cross-region replica
buckets, the replication role and a multi-region trail that logs the account
itself. One component per account. It is a per-account trail, not an
organization trail: `IsOrganizationTrail` is false.

```go
c, err := trail.New(ctx, "trail-"+account, &trail.Args{
	Account: account,
	Buckets: trail.Buckets{Trail: trailBucket, AccessLog: logBucket, Replica: replicaBucket},
	KeyAlias:          "alias/trail",
	KeyAdministrator:  rootARN,     // may manage the key (kms:*)
	TrailARN:          trailARNs,   // trails that may use the key; wildcards allowed
	DataEventResource: s3ARN,       // S3 data events the trail logs
	// DataEventExclusions: []string{bucketARN + "/"}, // optional, see below
	ReplicationRole: trail.ReplicationRole{
		Name:                "replication",
		PermissionsBoundary: boundaryARN,
	},
	Provider:        provider,        // the account, in the trail's region
	ReplicaProvider: replicaProvider, // the account, in the replica's region
	Names:           func(c trail.Child) string { /* the names your stack already uses */ },
	LegacyTopLevel:  true,            // adopting resources created without a parent
})
```

The component carries no ARN, bucket name or account id of its own: every one
is a caller input. The retention periods are fixed (see the table).

`Args.Encryption` says how the trail and its buckets are encrypted:

| Value | Meaning |
| --- | --- |
| `trail.EncryptionKMS` (default) | the key described below |
| `trail.EncryptionS3` | free S3 encryption for new log files; the key and alias stay declared, the key protected and retained on delete, because older log files need it |
| `trail.EncryptionS3NoKey` | no key at all. `KeyAlias`, `KeyAdministrator` and `TrailARN` are not needed |

Log files already written stay encrypted with the key for as long as a version
of them exists. The trail and replica buckets are versioned: the 365 day expiry,
like a rewrite, keeps the old version as a noncurrent one, for ever unless
`ExpireNoncurrentVersions` is set. S3 does not replicate SSE-KMS objects under this
component's replication rule, so a replica starts to fill only from the switch.
Going from `EncryptionS3` to `EncryptionS3NoKey` needs
`pulumi state unprotect` on the key first.

`Args.ExpireNoncurrentVersions` (and `fleet.TrailArgs.ExpireNoncurrentVersions`,
for every account at once) is off by default. Set, the trail and replica buckets:

- permanently delete a version 30 days after it stopped being the current one
  (`NoncurrentVersionExpiration`), so an expired log file is gone about 395 days
  after it was written;
- remove a delete marker with no version left under it, in a second rule
  `expired-delete-markers` (`ExpiredObjectDeleteMarker`).

Current objects keep their 365 days. It applies to versions the buckets already
hold, so those noncurrent for more than 30 days go at the first lifecycle run. A
deleted version cannot be recovered, and without Object Lock this includes a log
file that somebody deleted or overwrote: after 30 days it is gone from both
buckets. The access-log bucket is not versioned.

Children (all registered under the component; none protected or retained,
except the key with `EncryptionS3`):

| Child | Type | Default name | Provider |
| --- | --- | --- | --- |
| Key | `aws:kms/key:Key` | `<c>-kms-key` | Provider; rotation on |
| Key alias | `aws:kms/alias:Alias` | `<c>-kms-alias` | Provider |
| Trail bucket | `aws:s3/bucket:Bucket` | `<c>-bucket` | Provider |
| Trail bucket policy | `aws:s3/bucketPolicy:BucketPolicy` | `<c>-bucket-policy` | Provider; CloudTrail may read the ACL and put objects, HTTPS only |
| Trail bucket public access block | `aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock` | `<c>-public-access-block` | Provider |
| Trail bucket encryption | `aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2` | `<c>-sse` | Provider; KMS with the key |
| Trail bucket lifecycle | `aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2` | `<c>-lifecycle` | Provider; Glacier after 90 days, expire after 365 |
| Access-log bucket | `aws:s3/bucket:Bucket` | `<c>-access-log-bucket` | Provider |
| Access-log ownership | `aws:s3/bucketOwnershipControls:BucketOwnershipControls` | `<c>-access-log-ownership` | Provider; `BucketOwnerEnforced` |
| Access-log public access block | `aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock` | `<c>-access-log-public-access-block` | Provider |
| Access-log encryption | `aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2` | `<c>-access-log-sse` | Provider; AES256 |
| Access-log bucket policy | `aws:s3/bucketPolicy:BucketPolicy` | `<c>-access-log-bucket-policy` | Provider; HTTPS only |
| Access-log lifecycle | `aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2` | `<c>-access-log-lifecycle` | Provider; expire after 365 days |
| Trail bucket logging | `aws:s3/bucketLoggingV2:BucketLoggingV2` | `<c>-logging` | Provider; prefix `cloudtrail/` |
| Trail bucket versioning | `aws:s3/bucketVersioningV2:BucketVersioningV2` | `<c>-versioning` | Provider |
| Replica bucket | `aws:s3/bucket:Bucket` | `<c>-replica-bucket` | ReplicaProvider |
| Replica versioning | `aws:s3/bucketVersioningV2:BucketVersioningV2` | `<c>-replica-versioning` | ReplicaProvider |
| Replica encryption | `aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2` | `<c>-replica-sse` | ReplicaProvider; AES256 |
| Replica public access block | `aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock` | `<c>-replica-public-access-block` | ReplicaProvider |
| Replica bucket policy | `aws:s3/bucketPolicy:BucketPolicy` | `<c>-replica-bucket-policy` | ReplicaProvider; HTTPS only |
| Replica lifecycle | `aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2` | `<c>-replica-lifecycle` | ReplicaProvider; Glacier Instant Retrieval at once, expire after 365 days |
| Replication role | `aws:iam/role:Role` | `<c>-replication-role` | Provider; `ReplicationRole.PermissionsBoundary` |
| Replication role policy | `aws:iam/rolePolicy:RolePolicy` | `<c>-replication-policy` | Provider |
| Replication configuration | `aws:s3/bucketReplicationConfig:BucketReplicationConfig` | `<c>-replication` | Provider; depends on both versionings |
| Trail | `aws:cloudtrail/trail:Trail` | `<c>-trail` | Provider; multi-region, log file validation, global service events, management events and `DataEventResource` data events; depends on the trail bucket and its policy |

`Names` receives a `Child{Component, Kind, Account}`. The names it returns are
part of the URNs and must be unique. With `LegacyTopLevel` every child carries
one alias with `noParent`, the same type and the name `Names` gives it, so
adopting existing resources is not a replace.

`DataEventExclusions` (optional) lists S3 object ARN prefixes (`<bucket ARN>/`
plus an optional key prefix) whose object events the trail does not log, for a
bucket that is read at a volume that makes the events cost more than they are
worth. Empty, the trail keeps its classic event selector. Set, the trail uses
advanced event selectors: management events (all) and S3 object events with
`resources.ARN` NotStartsWith the exclusions. `fleet.TrailArgs` takes the same
as a map from account name to prefixes. The trail is updated in place.

`DynamoDBWriteTableSuffixes` (optional) lists table ARN endings, such as
`-orders`. The trail then also logs the data events that write to a DynamoDB
table whose ARN ends with one of them; reads are not logged. Empty, the
selectors are unchanged. Set, the trail uses advanced event selectors, and what
it logged before is still logged: the management events unless
`NoManagementEvents`, and the S3 data events (without exclusions, those of
`DataEventResource`). `fleet.TrailArgs` takes the same as a map from account
name to endings and refuses a name that is no account of the fleet. The trail is
updated in place. CloudTrail charges for data events.

Refused before anything is registered, all reported at once: no `Account`,
`Provider` or `ReplicaProvider`; a missing bucket name, key administrator,
trail ARN, data-event resource, replication role name or permissions boundary;
a `DataEventExclusions` entry that is not an S3 object ARN prefix; a
`DynamoDBWriteTableSuffixes` entry that is empty or cannot end a table name; a
key alias that is empty or lacks the `alias/` prefix; and a naming hook
returning an empty or repeated name.

## `pkg/engine/orgtrail`

`truvity:aws-structure:OrgTrail` deploys an organisation trail across two
accounts: the trail in the management account, its log bucket and its own KMS
key in a separate logs account. See the package documentation for the
prerequisites the component does not provide (trusted access for
`cloudtrail.amazonaws.com`, the trail created from the management account,
reader roles that already exist).

```go
c, err := orgtrail.New(ctx, "org-trail", &orgtrail.Args{
	ManagementAccount:   "management",
	LogsAccount:         "logs",
	ManagementAccountID: managementID,   // 12 digits
	OrganizationID:      orgID,          // o-...
	TrailName:           "org-trail",    // physical name; the policies name its ARN
	Region:              "eu-west-1",    // of ManagementProvider; Partition empty = "aws"
	Bucket:              bucketName,     // global name, the caller's
	KeyAlias:            "alias/org-trail",
	KeyAdministrators:   []pulumi.StringInput{deployRoleARN}, // no account-root statement
	Readers:             []pulumi.StringInput{readerRoleARN},  // optional; must exist
	RetentionDays:       365,
	RetentionMode:       orgtrail.Governance, // COMPLIANCE can never be shortened by anyone
	BypassGovernancePrincipals: []string{repairRolePattern},  // required under GOVERNANCE
	GlacierAfterDays:    90,             // optional; must be < RetentionDays
	ManagementProvider:  managementProvider,
	LogsProvider:        logsProvider,
})
// c.BucketName, c.BucketArn, c.KeyArn, c.TrailArn
```

Children (registered under the component, none protected or retained):

| Child | Type | Default name | Provider |
| --- | --- | --- | --- |
| Key | `aws:kms/key:Key` | `<c>-kms-key` | LogsProvider; rotation on; no account-root statement |
| Key alias | `aws:kms/alias:Alias` | `<c>-kms-alias` | LogsProvider |
| Bucket | `aws:s3/bucket:Bucket` | `<c>-bucket` | LogsProvider; created with Object Lock (only possible at creation) |
| Versioning | `aws:s3/bucketVersioningV2:BucketVersioningV2` | `<c>-versioning` | LogsProvider; Enabled |
| Object Lock | `aws:s3/bucketObjectLockConfigurationV2:BucketObjectLockConfigurationV2` | `<c>-object-lock` | LogsProvider; default retention with the mode and days |
| Public access block | `aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock` | `<c>-public-access-block` | LogsProvider |
| Encryption | `aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2` | `<c>-sse` | LogsProvider; SSE-KMS with the key, bucket key on |
| Ownership | `aws:s3/bucketOwnershipControls:BucketOwnershipControls` | `<c>-ownership` | LogsProvider; `BucketOwnerEnforced` |
| Lifecycle | `aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2` | `<c>-lifecycle` | LogsProvider; optional Glacier transition, expire at `RetentionDays`, noncurrent versions after 1 day, abort multipart after 7 |
| Bucket policy | `aws:s3/bucketPolicy:BucketPolicy` | `<c>-bucket-policy` | LogsProvider; CloudTrail for the one trail, readers, TLS only, bypass deny under GOVERNANCE |
| Trail | `aws:cloudtrail/trail:Trail` | `<c>-trail` | ManagementProvider; organisation, multi-region, log file validation, global service events, management events only; depends on the bucket, its policy, the key and the Object Lock configuration |

Refused before anything is registered, all reported at once: a missing account
name, provider, account id, organisation id, trail name, region, bucket or key
administrator; a malformed account id, organisation id, region, partition or
trail name; a key alias without the `alias/` prefix; a retention period that
is not positive or a mode other than `GOVERNANCE` or `COMPLIANCE`; an empty or
non-ARN bypass list under `GOVERNANCE`; a Glacier transition at or after the
end of retention; and a naming hook returning an empty or repeated name.

## `pkg/engine/guardduty`

`truvity:aws-structure:AccountRegionGuardDuty` deploys the alerting for
GuardDuty findings of one account in one region: an enabled detector and an
EventBridge rule that publishes every finding to an SNS topic through a role.
One component per account per region, because the detector, the rule and the
role's policy are regional and the topic is a per-region input. It creates
nothing at the organization level (no delegated administrator, organization
configuration, member accounts, protection plans or publishing destinations).

```go
c, err := guardduty.New(ctx, "guardduty-"+account+"-"+region, &guardduty.Args{
	Account:             account,
	Region:              region,        // feeds the role and rule names
	SNSTopicARN:         topicARN,      // may be in another account
	PermissionsBoundary: boundaryARN,   // set on the EventBridge role
	Provider:            provider,      // the account, in Region
	FindingPublishingFrequency: "FIFTEEN_MINUTES", // optional; empty = provider default
	Names:               func(c guardduty.Child) string { /* the names your stack already uses */ },
	LegacyTopLevel:      true,          // adopting resources created without a parent
})
```

The component carries no ARN or account id of its own: the topic and the
boundary are caller inputs. The topic's policy, which must let the account
publish, is the caller's.

Children (all registered under the component, none protected or retained, all
created with Provider):

| Child | Type | Default name | Notes |
| --- | --- | --- | --- |
| Detector | `aws:guardduty/detector:Detector` | `<c>-detector` | enabled; `FindingPublishingFrequency` (`FIFTEEN_MINUTES`, `ONE_HOUR` or `SIX_HOURS`) when set, else the provider default (AWS: `SIX_HOURS`) |
| EventBridge role | `aws:iam/role:Role` | `<c>-eventbridge-role` | named `eventbridge-sns-<region>`; trusts `events.amazonaws.com`; `PermissionsBoundary` |
| Role policy | `aws:iam/rolePolicy:RolePolicy` | `<c>-eventbridge-policy` | `sns-publish`: `sns:Publish` on `SNSTopicARN` |
| Rule | `aws:cloudwatch/eventRule:EventRule` | `<c>-rule` | named `guardduty-findings-<region>`; matches `aws.guardduty` / `GuardDuty Finding` |
| Target | `aws:cloudwatch/eventTarget:EventTarget` | `<c>-target` | target id `security-alerts-sns`; `SNSTopicARN` with the role |
| Detector features | `aws:guardduty/detectorFeature:DetectorFeature` | `<c>-feature-<name>` (lower case, `_` as `-`; not run through `Names`) | only for each entry of `DisabledFeatures` (such as `S3_DATA_EVENTS`): status `DISABLED`; none are created when it is empty; `New` only, not `NewImported` |

`Names` receives a `Child{Component, Kind, Account, Region}`. The names it
returns are part of the URNs and must be unique. With `LegacyTopLevel` every
child carries one alias with `noParent`, the same type and the name `Names`
gives it, so adopting existing resources is not a replace.

Refused before anything is registered, all reported at once: no `Account`,
`Region` or `Provider`; no `SNSTopicARN` or `PermissionsBoundary`; a
`FindingPublishingFrequency` that is none of the three values; and a naming
hook returning an empty or repeated name.

## `pkg/engine/sso`

IAM Identity Center access, as two components and two lookups. The boundary is
the unit that is created, kept and reviewed together: a permission set with its
policies is one component (`PermissionSet`), and the assignments on one target
account are one component (`AccountAssignments`). Neither spans the instance, so
a stack may manage some sets or some accounts only. Groups a directory sync
fills are looked up, never created; there is no group component.

The instance ARN, every principal id, every account id, every permission set
ARN and every AWS-managed policy ARN are caller inputs: the package carries
none. The provider is the caller's too (the region the instance lives in); it
is never defaulted.

### `truvity:aws-structure:PermissionSet`

```go
ps, err := sso.NewPermissionSet(ctx, "ps-"+key, &sso.PermissionSetArgs{
	InstanceARN:        instanceARN,           // the Identity Center instance
	Set:                registry.PermissionSet{Name: "set-a", SessionDuration: "PT8H", ManagedPolicies: managedARNs},
	BoundaryPolicyName: "boundary-a",          // optional: a customer managed policy, by name
	Provider:           provider,
	Names:              func(c sso.SetChild) string { /* the names your stack already uses */ },
	LegacyTopLevel:     true,                  // adopting resources created without a parent
})
// ps.Arn and ps.Set are what AccountAssignments takes.
```

Children (all registered under the component with Provider):

| Child | Type | Default name | Notes |
| --- | --- | --- | --- |
| Permission set | `aws:ssoadmin/permissionSet:PermissionSet` | `<c>-set` | `Set.Name`; `Set.SessionDuration` and `Set.Description` only when non-empty. **Protected and retained on delete** |
| Managed policy | `aws:ssoadmin/managedPolicyAttachment:ManagedPolicyAttachment` | `<c>-managed-policy-<i>` | one per `Set.ManagedPolicies`, in order; depends on the set |
| Inline policy | `aws:ssoadmin/permissionSetInlinePolicy:PermissionSetInlinePolicy` | `<c>-inline-policy` | when `Set.InlinePolicy` is non-empty; depends on the set |
| Boundary | `aws:ssoadmin/permissionsBoundaryAttachment:PermissionsBoundaryAttachment` | `<c>-boundary` | when `BoundaryPolicyName` is non-empty: a customer managed policy reference by name; depends on the set. **Retained on delete** (see below) |

`Set.Includes` is not read: whoever builds the assignments expands it. Only the
permission set is protected; deleting one revokes everyone's access, and the
attachments are recreated from it. The permission set and the boundary
attachment are both retained on delete, for different reasons (below).

**The boundary attachment is always `RetainOnDelete`.** The attachment's id is
the permission set's ARN and every one of its properties is ForceNew. Renaming
the resource or changing `BoundaryPolicyName` is therefore a replace whose
create and delete address the same object in AWS, and the delete removes
whatever boundary the set holds at that moment, including the one the create
just put: the set would have no boundary until the next provisioning. With
retain-on-delete the delete only forgets the state entry, so a replace can
never strip a live boundary. The option is not configurable.

- **Changing the boundary's name** is an in-place overwrite in AWS (the create
  puts the new reference on the set), and the preview shows a replace. That is
  expected.
- **Removing a boundary on purpose** is two steps outside the program: call
  `aws sso-admin delete-permissions-boundary-from-permission-set`, provision
  the set to its accounts, then drop `BoundaryPolicyName` (or the set) from the
  program. The retained delete leaves the state clean.
- **A state entry created by an older release** gets the flag only once the
  program has run with this one: update the stack once before renaming or
  replacing anything. A caller that carried its own transform for this can
  drop it.
- Changes to the boundary *document* are a policy-version update of the
  customer-managed policy, never a replace of the attachment. Boundaries are
  resolved by name in each account (see
  [One admin permission set](#one-admin-permission-set-for-the-whole-organization)).

`Names` receives a `SetChild{Component, Kind, Name, Index}` (`Index` is the
policy's position for `SetKindManagedPolicy`). The names it returns are part of
the URNs and must be unique. With `LegacyTopLevel` every child carries one alias
with `noParent`, the same type and the name `Names` gives it.

Refused before anything is registered, all reported at once: no `InstanceARN`
or `Provider`; no `Set.Name`; a `Set.SessionDuration` that is not `PT..H..M`; an
empty or repeated managed policy; an inline policy that is not JSON or is over
10240 bytes; and a naming hook returning an empty or repeated name.

### `truvity:aws-structure:AccountAssignments`

```go
a, err := sso.NewAccountAssignments(ctx, "assignments-"+account, &sso.AccountAssignmentsArgs{
	Account:     account,                      // feeds names only
	InstanceARN: instanceARN,
	TargetID:    accountID,                    // the target account's id
	Assignments: []sso.Assignment{{
		Principal:        "group-a",            // feeds names only
		PrincipalType:    "group",              // or "user"; empty is group
		PrincipalID:      groupIDs["group-a"],  // from sso.LookupGroupIDs
		PermissionSet:    "set-a",              // feeds names only
		PermissionSetARN: ps.Arn,               // or sso.LookupPermissionSetARN for a hand-made set
		LegacyNames:      []string{"older-name"},
	}},
	Provider:       provider,
	Names:          func(c sso.AssignmentChild) string { /* the names your stack already uses */ },
	LegacyTopLevel: true,
})
```

An `Assignment` is a resolved `registry.Assignment`: the registry names accounts
and OUs, and the caller resolves each to one target and every reference to an id
or ARN. One `ssoadmin.AccountAssignment` per assignment, named
`<c>-<permission set>-<principal>` (with `-user` for a user) by default, with
`PrincipalType` `GROUP` or `USER`, `TargetType` `AWS_ACCOUNT`. Nothing is
protected or retained.

Each `LegacyNames` entry becomes an alias with that name, so a renamed
assignment is a rename in state and not a replace; with `LegacyTopLevel` it is
the name under the stack (`noParent`), exactly as the plain `noParent` alias
that `LegacyTopLevel` adds to every assignment.

Refused before anything is registered, all reported at once: no `Account`,
`InstanceARN`, `TargetID` or `Provider`; an assignment without `Principal`,
`PrincipalID`, `PermissionSet` or `PermissionSetARN`; a `PrincipalType` that is
neither `group` nor `user`; a repeated (permission set, principal, type); an
empty `LegacyNames` entry; and a naming hook returning an empty or repeated
name.

### Break-glass: `sso.DeployBreakGlass`

```go
deployed, err := sso.DeployBreakGlass(ctx, logger, sso.BreakGlassArgs{
	Registry:         reg,                  // identity_center.break_glass and the accounts
	InstanceARN:      instanceARN,
	PrincipalID:      groupIDs["admins"],   // the break-glass principal's id
	PermissionSetARN: adminSet.Arn,         // the break-glass permission set's ARN
	Provider:         provider,
	Skip:             func(account string) bool { return inMyMatrix(account) },
})
```

Declares one `AccountAssignment` of the break-glass principal and permission
set on every account that is not `closed` and has an id (`Registry.BreakGlassTargets`),
wherever it sits, `ou: root` included. Each account is one `AccountAssignments`
component named `sso-break-glass-<account>` with one child named
`break-glass-<account>-<permission set>-<principal>` (`-user` for a user), or
by `Names`; `LegacyTopLevel` and `LegacyNames[account]` add aliases as for any
assignment. It returns the accounts it declared.

It adds break-glass beside the caller's other assignments. AWS holds a
(principal, permission set, account) once, so **`Skip(account)` must return true
for every account on which the caller's own assignments already grant the same
principal and set**; those accounts get nothing here. Names are checked before
anything is registered; a missing break-glass, instance, principal id,
permission set ARN or provider, or an empty or repeated name, is refused.

For the registry guard (`break-glass` below), pass
`preflight.Opts{BreakGlassBuilder: &preflight.BreakGlassBuilder{Skip: skip}}`
(or `preflight.LockoutWith`) with the same `skip`: the accounts the builder
reaches then count as reached, and the skipped ones must still be reached by the
registry's own assignments.

### Lookups

- `sso.LookupGroupIDs(ctx, identityStoreID, displayNames, provider)` reads each
  group's Identity Store id by display name (repeated names once) and returns a
  map from display name to id. Every group that cannot be read is reported
  together.
- `sso.LookupPermissionSetARN(ctx, instanceARN, name, provider)` reads the ARN
  of an existing permission set by name: for a set made by hand that this
  package does not manage.

## `pkg/engine/org`

The organizational structure, as one component per organizational unit, plus the
service control policy documents, which are rendered and never attached. The
boundary is the OU: an account is created inside exactly one OU and takes its id
as its parent, so the unit and its member accounts are created, protected and
reviewed together. An account is not its own component, and nothing spans the
organization, so a stack may manage some units only.

The organization is never managed. `org.LookupRootID(ctx, provider)` reads it
and returns the id of its root, the parent of a top-level unit; the package has
no resource for the organization and none is planned until the legacy owner of
it is decommissioned. The parent id, every unit and account name, every email,
the partition, the management account id, the regions and the bucket patterns
are caller inputs: the package carries none. The provider is the
management account's and is never defaulted.

### `truvity:aws-structure:OrganizationalUnit`

```go
rootID, err := org.LookupRootID(ctx, provider)
u, err := org.New(ctx, "unit-"+name, &org.Args{
	Unit:     registry.OU{Name: "unit-a"},
	ParentID: pulumi.String(rootID),               // the root's id, or another unit's id
	Accounts: []registry.Account{{Name: "acct-a", Email: "a@example.test"}},
	Provider: provider,
	Names:    func(c org.Child) string { /* the names your stack already uses */ },
	LegacyTopLevel: true,                           // adopting resources created without a parent
})
// u.Unit is the OU resource (its ID is a nested unit's ParentID); u.Accounts is by name.
```

Children (all registered under the component with Provider):

| Child | Type | Default name | Notes |
| --- | --- | --- | --- |
| Unit | `aws:organizations/organizationalUnit:OrganizationalUnit` | `<c>-ou` | `Unit.Name` under `ParentID`. **Protected and retained on delete** |
| Account | `aws:organizations/account:Account` | `<c>-account-<name>` | one per `Accounts`, in order; `Name`, `Email`, parent is the unit, `Tags` only when non-empty; depends on the unit. **Protected and retained on delete** |

`Names` receives a `Child{Component, Kind, Unit, Account}` (`Account` is empty
for the unit). The names it returns are part of the URNs and must be unique.
With `LegacyTopLevel` every child carries one alias with `noParent`, the same
type and the name `Names` gives it.

Unit and accounts are protected and retained on delete, as before the
extraction; nothing else is. `Unit.Parent`, `Unit.Reason` and
`Account.BaselineExempt` are not read.

Refused before anything is registered, all reported at once: no `Unit.Name`,
`ParentID` or `Provider`; an account without `Name` or `Email`; a repeated
account name; an account whose `OU` is another unit; a unit or account with an
`ID` (adoption by import is not built) or with `SCPs` (they are dormant); and a
naming hook returning an empty or repeated name.

### Service control policies (dormant)

`org.SCPs(org.SCPParams{...})` returns eight `registry.SCP`, in a fixed order:
`deny-leave-org`, `protect-cloudtrail`, `protect-audit-logs`, `deny-root-user`,
`restrict-regions`, `deny-data-export`, `require-encryption` and
`deny-public-access`. Each document is built from typed values and rendered as
indented JSON, then checked to be valid JSON of at most 5120 bytes
(`registry.MaxSCPBytes`).

`SCPParams` is all caller input and all required: `Partition` (the word after
`arn:`), `ManagementAccountID` (the one account allowed to change CloudTrail),
`AllowedRegions` (written in the order given), `ReplicationExemptBuckets` and
`PublicAccessBlockExemptBuckets` (S3 bucket name patterns). Every problem is
reported at once.

Nothing here creates a policy or an attachment: no component takes SCPs, and an
OU or account that lists some is refused. The scope the policies had in the
estate they were extracted from, for whoever activates them (behind the lockout
check of docs/decisions/0002-safety.md, on a test OU first): the organization
root for `deny-leave-org`, `protect-cloudtrail`, `protect-audit-logs` and
`restrict-regions`; every unit but the management one for `deny-root-user`; the
customer unit alone for `deny-data-export`, `require-encryption` and
`deny-public-access`.

## `pkg/backend`

The storage a Pulumi state backend lives in, per account. Plain resources, no
component: the logical names are the API.

```go
b := backend.Bucket{
	Account: "acct", AccountID: id, Name: backend.BucketName(id, "region-a"),
	KMSAlias: backend.KMSAlias(), Region: "region-a",
	ReplicaRegion: "region-b", ReplicaName: backend.BucketName(id, "region-b"),
}
res, err := backend.NewBucket(ctx, logger, b, provider)
err = backend.NewReplication(ctx, logger, b, res, provider, backend.Replication{
	Profile: profile, AssumeRoleARN: roleOrNil, Partition: "aws", BoundaryName: "boundary",
})
```

| Logical name | Type |
| --- | --- |
| `pulumi-state-<account>/kms-key`, `/kms-alias` | KMS key (rotation on), alias |
| `pulumi-state-<account>/bucket` | S3 bucket |
| `.../bucket-versioning`, `/bucket-encryption`, `/bucket-pab`, `/bucket-https-policy` | versioning, SSE-KMS with bucket key (or SSE-S3, see below), public access block, TLS-only policy |
| `.../bucket-lifecycle` | noncurrent versions expire after 30 days |
| `pulumi-state-<account>-replica-provider` | provider of the replica region |
| `pulumi-state-<account>-replica/{kms-key,kms-alias,bucket,bucket-*}` | the replica and its baseline |
| `pulumi-state-<account>-replica/{replication-role,replication-policy,replication-config}` | replication |

Outputs: `<account>-backend-url`, `<account>-bucket-name`, `<account>-kms-key-arn`.

URLs for a stack's `Pulumi.<stack>.yaml` and `pulumi login`:
`backend.URL(accountID, region, profile)` is the backend
(`s3://pulumi-state-<accountID>-<region>?awssdk=v2&region=…&profile=…`), and
`backend.SecretsProviderURL(region, profile, opts...)` the secrets provider
(`awskms://alias/pulumi-state?awssdk=v2&region=…&profile=…`).
`backend.WithContextPurpose(p)` appends `&context_purpose=<p>`, for a key whose
policy allows Pulumi only with the encryption context `{purpose: <p>}`.

### Encryption and keys

A bucket uses a key for two things: its default encryption and, under
`KMSAlias`, the Pulumi secrets provider of the stacks in it. Only the second
needs a customer key.

| Field | Effect |
| --- | --- |
| `S3Encryption` | bucket and replica use SSE-S3; the replication role gets no `kms:` permission. The key and alias under `KMSAlias` stay. The replica key stays too, now protected and retained on delete |
| `NoReplicaKey` | no key or alias in the replica region. Needs `S3Encryption` |
| `ExistingKeyARN`, `DynamicExistingKeyARN` | no new key: the alias points at this one, so several buckets of an account can share one key. The second form takes an ARN known only at deploy time and is not checked |
| `LegacyKeyAlias` | keeps the key the bucket had before, under this alias (protected, retained on delete) |

**Switching to `S3Encryption`** changes new objects only. Objects already
written stay encrypted with the old keys until they are rewritten (copy each
object over itself with `--sse AES256`) or expire, so the keys must live until
then. A replica's noncurrent versions do not expire by themselves.

**Moving to a shared key.** Ciphertext names its key, not the alias, so stacks
keep working after the alias moves as long as the old key exists and their role
may decrypt with it. Each stack then moves with
`pulumi stack change-secrets-provider <the same URL>`, which makes a new data
key under the alias and re-encrypts the state; commit the new `encryptedkey`.
Checkpoints in the history and in backups keep the old one: their secrets are
unreadable once the old key is gone.

**Dropping the replica key.** Apply `S3Encryption` first, rewrite or expire the
old replicas, then set `NoReplicaKey`. Pulumi refuses to drop a protected
resource: `pulumi state unprotect` the replica key first. The key stays in AWS
(retain on delete) until you schedule its deletion.

## `pkg/awsprofile`

AWS access by named profile, cached per `awsprofile.Manager` (`NewManager(logger)`):

| Method | Returns |
| --- | --- |
| `GetAWSConfig(ctx, profile)` | AWS SDK v2 config, region from the profile |
| `GetAWSConfigWithRegion(ctx, profile, region)` | AWS SDK v2 config in that region |
| `GetAccountID(ctx, profile)` | the account id of the profile's credentials (STS) |
| `GetAWSProvider(ctx, profile)` | Pulumi provider `provider/aws/<profile>`, region from the profile |
| `GetAWSProviderWithRegion(ctx, profile, region)` | Pulumi provider `provider/aws/<profile>/<region>`, shared by every Manager of the same program run |

The provider names are API: a stack's state holds them.

## `pkg/dns`

Route 53 zones, delegation and records. Plain resources: the logical names are
the API. Every zone (`<prefix>/<zone>/zone`) is `protect`ed, made or imported:
a delete or replace of one fails until it is unprotected (decision 0005).

| Function | Creates |
| --- | --- |
| `NewPublicZone`, `NewPrivateZone`, `Deploy` | `<prefix>/<zone>/zone`, and `<prefix>/<zone>/delegation` (NS in the parent) when a parent is named. `Import: true` adopts an existing zone and its NS record instead |
| `AssociateZone` | `<resource>/assoc`, preceded by `<resource>/auth` when the VPC is in another account |
| `DeployRootZone` | a root private zone; exports `root-private-zone-{id,name,name-servers}` |
| `DeployEnvironmentZone` | a child private zone delegated from the root (`private-zone-{id,name,name-servers}`) and, across accounts, the parent zone's association with the child's VPC |
| `DeployPrivateEntryRecords` | `private-entry-<slug>` (A) and `cross-cluster-<slug>` (CNAME at the load balancer found by `LoadBalancerTag`); the slug function is the caller's |
| `NewDeviceRecord` | one A record at the IPv4 of the live device among the candidates (`PickDevice`: newest `LastSeen` wins, a tie is refused) |
| `LookupZoneIDByName` | an SDK lookup, private zones without a VPC association included |

## `pkg/alerting`

`alerting.Security(ctx, logger, alerting.Args{...})` deploys, in the management
account, per region: `alerting-provider-<region>`, `security-alerts-<region>`
(topic), `security-alerts-policy-<region>`, `alert-ingress-subscription-<region>`;
in the primary region also `alert-ingress-heartbeat-rule` and
`alert-ingress-heartbeat-target`; and once `alerting-provider-iam`,
`chatbot-slack-role`, `chatbot-readonly-access` and `security-alerts-chatbot`.
It returns the topic ARN of each region. `alerting.DeliveryPolicy()` is the
subscription delivery policy.

`guardduty.NewImported` (in `pkg/engine/guardduty`) adopts an existing detector
and routes its findings: `<prefix>-detector` (imported, retained),
`<prefix>-rule`, `<prefix>-eventbridge-role`, `<prefix>-eventbridge-policy`,
`<prefix>-target`.
`guardduty.NewManagement` runs `NewImported` for the management account in
every region it is given, with the detector ids as inputs: provider
`guardduty-management-provider-<region>`, prefix `guardduty-management-<region>`,
rule `guardduty-findings-<region>` (`ManagementRuleName`), target id
`guardduty-management-sns`. It refuses a region without a detector id or a topic,
and a detector id for a region it was not asked to adopt.

## `pkg/cost`

`cost.Deploy(ctx, logger, cost.Args{...})`, in the payer account: `cost-alerts-provider`;
`cost-budgets-topic`, `cost-anomalies-topic` with `-policy` and the subscriptions
`cost-budgets-alert-ingress`, `cost-anomalies-alert-ingress`; `cost-budget-total`
and `cost-budget-<account>`; `cost-anomaly-monitor-services` (imported, protected,
retained), `cost-anomaly-monitor-<account>` (when `PerAccountMonitors`) and
`cost-anomaly-subscription`; `compute-optimizer-enrollment`,
`cost-allocation-tag-<key>` and `cost-category-<name>` when the spec asks.

## `pkg/ssosync`

`ssosync.Deploy(ctx, logger, ssosync.Args{...})`: `ssosync-lambda-role`, `ssosync-lambda-basic`,
`ssosync-lambda-sso-policy`, `ssosync-log-group`, `ssosync-lambda`, `ssosync-scheduler-role`,
`ssosync-scheduler-invoke-policy`, `ssosync-schedule`. Exports `ssosync_lambda_arn`.
## `pkg/engine/sso` planning, `pkg/boundary`

`sso.DeploySets` registers `sso-ps-<key>` (children `ps-<key>`, `ps-<key>-policy-<i>`,
`ps-<key>-boundary`); `sso.DeployAssignments` registers `sso-assignments-<scope>` (children
`assignment-<scope>-<set name>-<principal>`); `sso.DeployLegacyAssignments` registers
`sso-legacy-assignments-<account>` (children `legacy-assignment-...`).
`boundary.Policies(boundary.Spec{...})` returns the `registry.Boundary` list in the order admin,
viewer, default, ACK IAM, CAPA, EKS Auto Mode node, deploy, project, audit, then the role, controller
and project shapes below (a generation whose names are empty is left out, `Default` and `EKSAutoNode`
are always rendered).

### Role, controller and project boundaries

A second generation of shapes, named by `Names.RoleAdmin`, `RoleDeployer`, `RoleAuditor`,
`ACKControllerIAM`, `ACKControllerEKS`, `ACKControllerS3`, `ACKControllerKMS`, `ACKControllerDynamoDB`,
`ProjectACK`, `EmployeeACK` and `ProjectWorkload`, all or none. It is additive: the old documents are
byte for byte what they were and are rendered beside the new ones, so an account can hold both while
roles move. `Spec` gains `ProjectBucketPrefix`, `ACK` (`ACKScope`) and `LegacyProjectNames`.

| Name | Document | Kind |
|---|---|---|
| `RoleAdmin` | the admin document (all `OrgAdmin` variants); delegates itself and each boundary of its hierarchy entry by exact name, no wildcard | human, allow all + denies |
| `RoleDeployer` | the deploy document + a name rule `<cluster>-<project>.*` from the request tags; delegates what its entry lists | human, allow all + denies |
| `RoleAuditor` | the audit document | human, allow all + denies |
| `ACKControllerIAM` | create and manage roles `*-<slug>-*` (`ACK.IAMRoleSlugs`) tagged `services.k8s.aws/namespace=ACK.IAMNamespace`, under the delegated boundary; inline policies only; assume the builders | machine, allowlist |
| `ACKControllerEKS` | Pod Identity associations, `iam:PassRole` for `IAMRoleSlugs` + `PodIdentityRoleSlugs` roles only (`iam:PassedToService` `StringEqualsIfExists`), two reads; assume the builders | machine, allowlist |
| `ACKControllerS3` | `s3:*` on the buckets `ACK.Buckets` (not their objects), list buckets; assume the builders | machine, allowlist |
| `ACKControllerKMS`, `ACKControllerDynamoDB` | reads; assume the builders | machine, allowlist |
| `ProjectACK`, `EmployeeACK` | builder: see below | machine, allowlist |
| `ProjectWorkload` | data actions on the project's own keys, buckets and ECR repositories; deny `iam:*` | machine, allowlist |

**Names.** The package fixes no name. Every boundary name starts with `Spec.Prefix`, and the documents deny
editing any policy named `Spec.Prefix` + `*` (except in the management variant of the admin, below). Telling
the generations apart in the name (for example one sub-prefix for the human role boundaries and another for the
machine tier) is the caller's scheme: `Spec.ClassPrefix` and its wildcard apply only to the old `Names.Admin`,
which delegates to the whole class. `RoleAdmin` and every other new shape delegate by exact name only, so a
boundary added to a hierarchy entry is a reviewed edit and a boundary nobody listed is out of reach.

Delegation: `RoleAdmin` reaches every boundary its entry lists; `ProjectACK`, `EmployeeACK` and `RoleDeployer`
(final form) reach `ProjectWorkload` only, by exact name (a wildcard would let a project mint a role under a
boundary that mints roles); `ACKControllerIAM` reaches what its entry lists; `ProjectWorkload` has no IAM, so the
chain ends. `Validate` refuses a pattern as a delegate, a builder that delegates anything but `ProjectWorkload`
and an IAM controller or deployer with no delegate.

**Builders.** One document serves every account and project, because it reads the principal's own role tags
(`${aws:PrincipalTag/project}`, `${aws:PrincipalTag/cluster}`); the roles must carry both. A builder:

- creates a role only named `<cluster>-<project>.*` whose request tags `project` and `cluster` equal its own,
  bound by the delegated boundary; updates, tags, passes (to Pod Identity only) and deletes only roles that carry
  its `project` tag; attaches only policies named `<cluster>-<project>.*`, never an AWS-managed one;
- binds Pod Identity associations only in its own cluster;
- administers buckets `<ProjectBucketPrefix><cluster>-<project>-*` at bucket level (no object access) and KMS
  aliases `alias/<cluster>-<project>-*`; creates keys only with `aws:RequestTag/project` equal to its own, and
  manages keys that carry its tag;
- creates DynamoDB tables named `<cluster>-<project>-*` only with `aws:RequestTag/project` equal to its own, and
  administers those that carry its tag: describe, tags, `GetResourcePolicy` (the controller reads it on every
  reconcile), `UpdateTable`, continuous backups (point-in-time recovery) and time to live. No item action, no
  `DeleteTable` (the controller retains a table) and no `PutResourcePolicy` or `DeleteResourcePolicy`;
- is **denied** setting `project` or `cluster` to any other value on `iam:CreateRole` and `iam:TagRole`, and
  `iam:UntagRole` of either key, because the workload boundary scopes keys, buckets and repositories by the
  role's `project` tag: a role re-tagged for another project would reach its data;
- is **denied** any request, in any service, that names the tag key `installation` (`DenyInstallTag`), at
  creation or later, to set or to remove it: the edge installation boundary decides access by that tag on a key or
  a table, so a builder must not stamp it. A request that names no tag key, or only `project` or `cluster`, is
  not touched. `component` is guarded by value (the audit seal) and `project` and `cluster` are the builder's own;
- is **denied** `kms:ScheduleKeyDeletion` and `kms:DisableKey`, and removing a role's or a user's permissions
  boundary (one statement, `DenyKeyRetireBoundaryDelete`); key policies, grants, object-level S3, SSM,
  DynamoDB items, SQS, users, instance profiles and OIDC providers are not allowed at all.

A project name must not be a hyphen-prefix of another (`x` and `x-y` share `<prefix><cluster>-x-`): KMS aliases and
buckets cannot hold the `.` that separates roles and policies. `EmployeeACK` is the same document under its own
name for an employee sandbox, whose `project` tag is the sandbox's own; it has no legacy form.

**Transition.** `LegacyProjectNames: true` renders `ProjectACK` and `ProjectWorkload` that also accept the names
projects used before the rule (`<cluster>-*<project>-*` for roles and policies, `<prefix><cluster>-*<project>-*`
for buckets), adds to `ProjectACK` an explicit deny of the platform roles those patterns reach
(`<cluster>-<slug>-*` for each of `ACK.IAMRoleSlugs`), and drops the deployer's name rule. Rendering the same
names with `false` is a new version of the same policies: nothing is re-attached. For `RoleAdmin` the transition
is the hierarchy (list the old boundaries as delegates until nothing uses them).

**Size.** IAM limits a managed policy to 6,144 characters. A test renders every document in every form and
refuses one over the limit. The largest is the transition builder, 6,140 characters with short names (four
to spare); longer boundary names, a longer bucket prefix or more `ACK` entries use the rest. SQS is not in the
builder for that reason and because no project uses it yet; add a reviewed statement with the first user, and make
room first (the builder's reads, and its role actions with the attach and boundary guards, are one statement each
for that reason).
Each document has a golden file in `pkg/boundary/testdata/current`; `go test ./pkg/boundary -update` rewrites them.

### The edge installation boundary (`EdgeInstallation`)

`Names.EdgeInstallation` names one more boundary, optional and independent of both generations (leave it empty
to render none; naming it changes no other document, and adds the name to the delegator's list only if the
caller's `Hierarchy` says so). It bounds the role of an edge installation: one vendor and one customer, one edge
gateway spanning every site behind it, running a service that signs tokens with KMS keys and keeps its state in
one DynamoDB table. It reads one principal tag, `installation`, and matches it to the resource tag of the same
name, so a new site needs no IAM change: its keys are usable as soon as they carry the tag.

The installation match is three conditions: `aws:ResourceTag/installation` equals `${aws:PrincipalTag/installation}`,
`aws:ResourceAccount` equals `${aws:PrincipalAccount}` (the principal's own account), and
`aws:PrincipalTag/installation` is `StringLike` `?*` (a tag value can be empty, and an empty value on both sides
would match; an empty or missing principal tag matches nothing).

The role may use only the two kinds of key the service has, each on that kind only: a P-256 signing key under the
session alias space, and the P-384 key-agreement key under the wrapping alias. A key of another type, or one with no
alias or one outside the pattern, is refused even when it carries the installation tag. The alias pin works together
with the installation match, not instead of it: the vendor is not a principal tag of the session role, so the vendor
position of the alias is a wildcard and the installation tag names the installation. `kms:KeySpec`, `kms:KeyUsage`
and `kms:ResourceAliases` are condition keys of `Sign`, `GetPublicKey` and `DeriveSharedSecret` in the AWS Service
Authorization Reference. `GetPublicKey` is on both keys: the service reads the public half of the key-agreement key
when it starts. The two alias patterns are one constant each in the library (`edgeSessionAlias`,
`edgeWrappingAlias`), shared with the boundaries of the roles that create the keys.

| Statement | Allows | Condition |
|---|---|---|
| `AllowSignOwnSessionKeys` | `kms:Sign`, `kms:GetPublicKey` on any key | the installation match below, and `kms:KeySpec` equals `ECC_NIST_P256`, `kms:KeyUsage` equals `SIGN_VERIFY`, and `kms:ResourceAliases` has a value `ForAnyValue:StringLike` `alias/*/*/edge/session/*` (a key with no alias has an empty set and matches nothing) |
| `AllowDeriveOwnWrappingKey` | `kms:DeriveSharedSecret`, `kms:GetPublicKey` on any key | the installation match below, and `kms:KeySpec` equals `ECC_NIST_P384`, `kms:KeyUsage` equals `KEY_AGREEMENT`, and an alias `ForAnyValue:StringLike` `alias/*/*/edge/installation/wrapping` |
| `AllowDescribeOwnInstallationKeys` | `kms:DescribeKey` on any key | the installation match only |
| `AllowDynamoDBOwnInstallationTables` | `GetItem`, `BatchGetItem`, `Query`, `PutItem`, `UpdateItem`, `ConditionCheckItem`, `DeleteItem` on `table/*` | the installation match |
| `DenyIAM` | denies `iam:*`, so the role cannot tag, re-tag or pass a role and the chain ends here | |
| `DenyTagChangeOnKeysAndTables` | denies `kms:TagResource`, `kms:UntagResource`, `dynamodb:TagResource` and `dynamodb:UntagResource` on any resource, whatever the tag key (creating a key or a table with tags is authorized as a tag action and is refused too) | |
| `DenySessionTagsOnProtectedKeys` | denies `sts:TagSession` | a tag key among `installation`, `customer`, `cluster`, `component` and `project` (`ForAnyValue:StringEqualsIgnoreCase` on `aws:TagKeys`) |

The access decision rests on tags, so the role may not change any of them: not a role's (`DenyIAM`), not a key's or a
table's, and not a session's. The three Denies are belt and braces over an allowlist that reaches none of these
actions. They bound only this role. They do not stop another principal from tagging a key or a table, and they do not
decide who may set session tags when the role is assumed: the policies of the principals that tag keys and tables, and
the role's trust policy, do that.

The table `Resource` is `table/*`, and IAM's `*` spans a `/`, so it also covers a table's indexes and streams. A
`Query` on an index is allowed and still gated by the table's `installation` tag (an index has no tag of its own);
no stream action is allowed. Transactions (`TransactWriteItems`, `TransactGetItems`) are authorized by the item
actions they carry, so they work on the role's own tables; there is no transaction action to grant or deny.

Nothing else is allowed: no `kms:Decrypt`, `Encrypt`, `ReEncrypt*`, `GenerateDataKey*` or `Verify`, no key or table
administration, no `Scan`, no `DescribeTable`, no S3, ECR, SSM, Secrets Manager, STS or SQS. It is a leaf: `Validate` refuses
delegates on it and a name shared with another boundary. Inside one installation IAM does not keep the sites
apart; the service's own per-site keys do. Its golden file is
`pkg/boundary/testdata/current/final-member-tech-edge-installation.json`.

### The edge deployer boundaries (`EdgeInstallationDeployer`, `EdgeKeys`)

Two more optional names bound the roles that make what the edge installation role uses. Leave them empty to render
none; naming them changes no other document, and adds a name to the delegator's list only if the caller's
`Hierarchy` says so. Both make resources the installation boundary trusts by one tag, `installation`, so what they
may stamp that tag on is the point of both: a value of the shape `<vendor>-edge-<customer>` (a vendor and a customer of
at least one character each, 32 characters at most; IAM has no character classes, so the alphabet is not checked),
written once with the resource, and never rewritten or removed. A boundary limits only the role it is attached to:
who may assume either role, with which session tags, and who may edit it, are the role's trust policy and the
organization's own rules.

**Trust requirement, for both roles.** The roles' own tags are load-bearing: `${aws:PrincipalTag/cluster}` pins the
deployer's Pod Identity clusters and `${aws:PrincipalTag/vendor}` pins the vendor's keys and aliases. A session tag of the
same key would override the role's tag, so the trust policy must grant no `sts:TagSession`, or must explicitly deny session
tags named `vendor`, `cluster`, `installation`, `customer`, `component` and `project`. Each boundary's
`DenySessionTagsOnProtectedKeys` covers only the sessions the role itself chains onward, not the session it runs in; that
one is set when the role is assumed, by the trust policy, which no boundary statement reaches.

**`Names.EdgeInstallationDeployer`** bounds the role the edge installation stack runs as, one per account. It needs
`Names.EdgeInstallation` and its `Hierarchy` entry must delegate exactly that boundary (`Validate` checks both): it
may create the installation's role only under it. The estate names its boundaries `pb@...`, under no path, so the delegate
is `arn:<partition>:iam::*:policy/pb@tech-edge-installation`.

| What it may do | How it is held |
|---|---|
| create the installation's role (`iam:CreateRole`, `iam:TagRole`) | the role's `iam:PermissionsBoundary` is the edge installation boundary; the name is `*-<installation tag>.app-session`, built from the request tag, so name and tag cannot disagree; no path (`DenyRoleWithPath`: a path such as `/edge-keys/` belongs to the vendor deployers' roles). No `ResourceTag` is asked of `iam:TagRole`: a create with tags is authorized as a tag request before the role has a tag |
| read, change the trust of, and delete a role it made | name `*-edge-*.app-session` and an `installation` tag of the shape |
| put and delete a role's inline policies | the same, and the role must still carry the edge installation boundary (`ArnLike` on `iam:PermissionsBoundary`, a condition key IAM evaluates on these actions against the role's current boundary). No attach and no detach |
| pass the role (`iam:PassedToService` `pods.eks.amazonaws.com`, `StringEqualsIfExists`) and make the Pod Identity associations | the clusters named by the deployer role's own `cluster` tag, in its own account (the role needs that tag). Tag scoping of the associations is not in yet: the role it may pass is the one it made. **The stack creates the associations untagged**: a request that names tag keys is checked against the cluster, and a cluster that carries a project, cluster, component or customer tag is refused by the claiming Denies |
| create the wrapping key (`kms:CreateKey`, `kms:TagResource`) | `kms:KeySpec` `ECC_NIST_P384`, `kms:KeyUsage` `KEY_AGREEMENT`, `kms:KeyOrigin` `AWS_KMS`, not multi-Region (`kms:MultiRegion` false); the request tag `installation` of the shape. No pin on the tag Allow: it also authorizes the tag request a create with tags makes |
| alias it (`alias/<vendor>/<customer>/edge/installation/wrapping` only) | the key must already carry an `installation` tag of the shape and be a P-384 key |
| read, describe, enable, disable the key, `kms:ScheduleKeyDeletion` | key carries the tag and is P-384; deletion only with `kms:ScheduleKeyDeletionPendingWindowInDays` at least 30 (`NumericGreaterThanEqualsIfExists`, the key exists on that action alone, and a request that names no window gets KMS's default, 30). No `Sign`, `Decrypt`, `DeriveSharedSecret`, `GetPublicKey`, key policy, grant or `CancelKeyDeletion` |
| create the table (`dynamodb:CreateTable`, `TagResource`), then its settings and delete it | name `*-<installation tag>-session`, in its own account, the table carries the tag; no item action at all |

The stack uses **inline role policies** (`iam:PutRolePolicy`) only. The deployer cannot attach or detach a managed
policy, AWS-managed ones included, and has **no `iam:CreatePolicy`** (nor `CreatePolicyVersion`, `DeletePolicyVersion` or
`DeletePolicy`); there was no room for them in the document. `DenyBoundaryPolicyEdit`
refuses policy-version edits and policy deletion on every policy named with the estate's boundary prefix (`pb@*`);
`DenyBoundaryChange` refuses setting or removing the boundary of any role.

**One deployer serves every installation of its account**, and puts policies on the roles of all of them, so it has
indirect use of every edge installation in the account, within each role's own boundary. The boundary limits what it
can make, not which installation it reaches. It is a P-384-only role for keys, so it does not touch the vendors'
P-256 signing keys.

Tags. `DenyLongInstallation` and `DenyOtherTagKeys` hold every request, in any service, to a tag value of at most
32 characters and to the five tag keys `installation`, `customer`, `cluster`, `component` and `project`, compared
case-sensitively, so a resource can never carry both `installation` and `Installation`. **The stack must set no
tag key beyond those five, default tags included, and creates Pod Identity associations with no tags at all**: a Pulumi provider's default tags (a `Name`, `ManagedBy`)
would be refused. `DenyRetagInstallation` and `DenyUntagInstallation` refuse a tag or untag naming the `installation`
key, in any case, on a resource that already has one (creating with tags is not refused: the resource has no tag yet).
`DenyClaimProject`, `DenyClaimCluster`, `DenyClaimComponent` and `DenyClaimCustomer` refuse any tag request on a
resource that already carries that tag (`Null` on `aws:ResourceTag/<key>` and on `aws:TagKeys`; each key is a statement
of its own because the keys of one condition are ANDed). `DenyTagAliasedKey` refuses tagging a key that has any alias.
Together, a role, key or table that already carries a project, cluster, component, customer or installation tag, or a key
that has an alias, cannot be claimed for an installation by stamping it. The one claimable resource left is an untagged,
unaliased one; the account's rule that every key and table is tagged at creation covers it. DynamoDB may not report a
request's tag keys on `CreateTable`; the tag value and the name still hold. `DenySessionTagsOnProtectedKeys` is the edge
installation boundary's, with `vendor` added. `DenyKeyLockoutBypass` refuses any action that sets
`kms:BypassPolicyLockoutSafetyCheck` to true (`CreateKey`, `PutKeyPolicy`), on every action, as the vendor keys boundary's
does for `CreateKey`. The document is within about 20 characters of IAM's limit with the short names the tests use
(and about 45 with `pb@` names and the `aws` partition), so a new statement needs room made first.
Golden file `pkg/boundary/testdata/current/final-member-tech-edge-installation-deployer.json`.

**`Names.EdgeKeys`** bounds the role of one vendor's deployer that makes the per-site signing keys of that vendor's
installations. It is a leaf. One document serves every vendor: it reads the role's own tag `vendor`, so
`<vendor>-edge-?*` and `alias/<vendor>/*/edge/session/*` are the vendor's, and a second vendor needs a second role and no
second document. Put the same vendor literally in the role's own policy as well: the effective permission is the
intersection of the two, so a wrong tag or a wrong policy empties the permission and cannot widen it. No statement
allows anything unless the vendor tag is non-empty and holds neither `-edge` nor `/` (a vendor `a` would otherwise reach
the installations of a vendor `a-edge`).

| What it may do (vendor `<v>`) | How it is held |
|---|---|
| `kms:CreateKey` | `kms:KeySpec` `ECC_NIST_P256`, `kms:KeyUsage` `SIGN_VERIFY`, `kms:KeyOrigin` `AWS_KMS`, not multi-Region; request tag `installation` like `<v>-edge-?*`, at most 32 characters; tag keys within the five (case-sensitive `ForAllValues:StringEquals`) |
| `kms:TagResource` | the same request tag and tag keys (this is the call a create with tags makes; no KeySpec pin here) |
| `kms:CreateAlias`, `UpdateAlias`, `DeleteAlias` on the alias | only `alias/<v>/*/edge/session/*`; never the installation's wrapping alias `alias/<v>/<customer>/edge/installation/wrapping`. The alias statement carries the account and vendor conditions only |
| the same actions, on the key | a separate statement: the key carries the vendor's installation tag and is P-256. An alias has no tag and no key spec, so the two resources must not share a statement |
| read, describe, enable, disable, schedule deletion | only P-256 keys with the vendor's installation tag; deletion only with a window of at least 30 days |

Denies: `DenyRetagInstallation` (`kms:TagResource` where `aws:ResourceTag/installation` exists and the request names
`installation`) and `DenyUntagInstallation`, both `ForAnyValue:StringEqualsIgnoreCase` on `aws:TagKeys`, so any case of
the key is caught; `DenyClaimProject`, `DenyClaimCluster`, `DenyClaimComponent` and `DenyClaimCustomer` (`kms:TagResource`
on a key that already carries that tag); `DenyTagOrAliasOutsideSessionAliases` (`kms:TagResource`, `kms:CreateAlias` and
`kms:UpdateAlias` on a key that has an alias outside `alias/<v>/*/edge/session/*`); `DenyKeyLockoutBypass`;
`DenyCancelKeyDeletion`; `DenyIAM`; `DenySessionTagsOnProtectedKeys`, which also names `vendor`. After creating a key,
every later tag or untag by this role is refused. The wrapping key's own tag protection holds only if its creator is a
role under a boundary of this kind.

What this boundary cannot close: an existing key with no alias and no tag at all looks, to IAM, like a key just created,
so the role could tag it, and alias it into the vendor's own space. A key that already carries a project, cluster,
component, customer or installation tag, or an alias outside the vendor's session aliases, cannot be claimed. The
account's rule that every customer-managed key is tagged at creation closes the rest, and an inventory that finds no
such key before the role is made. Golden file `pkg/boundary/testdata/current/final-member-tech-edge-keys.json`.

### The runners boundary (`Grun`, deprecated)

_Deprecated: declare the boundary as an `Extra` (next section), with the document the stack returns. `Names.Grun` and `Spec.Grun` stay for one release and render what the `Extra` of the same document renders._

`Names.Grun` names one more boundary, optional and independent of both generations (leave it empty to render
none; naming it changes no other document). It bounds the roles the self-hosted runners stack
([cdk-github-runners](https://github.com/CloudSnorkel/cdk-github-runners)) creates, whose Step Functions state
machines start ECS tasks and so must pass the task and execution roles, which `Default` and `Project` deny.
`Spec.Grun` (`GrunScope`) is required with it:

| Field | Meaning |
|---|---|
| `RolePrefix` | the name prefix of the stack's roles, such as `grun-`: the only roles that may be passed |
| `PassedToServices` | the services a role may be passed to (`iam:PassedToService`), such as `ecs-tasks.amazonaws.com` |
| `ServiceLinkedRoles` | the services whose service-linked role may be created (`iam:AWSServiceName`), such as `ecs.amazonaws.com`; empty allows none |

The document is allow all, then denies: IAM writes, except `iam:PassRole` on `role/<RolePrefix>*` and only to
`PassedToServices`, and except `iam:CreateServiceLinkedRole` for `ServiceLinkedRoles`; editing a boundary policy;
removing a boundary. Both exceptions are carved out by the condition key that scopes them (an absent key matches
`StringNotEquals`, so every other `iam:Create*` stays denied). There is no `iam:CreateRole`: the stack's roles are
created by CloudFormation as the deploying human role, so the boundary is a leaf in the hierarchy and delegates
nothing. `Validate` requires a hierarchy entry for it, refuses delegates on it, and refuses an empty scope. Its
golden file is `pkg/boundary/testdata/grun.json`.

### Extra boundaries: a component declares its own

A component knows what its principals need; this package knows what the estate requires of every boundary. A
component returns its boundary as a typed `policy.Document` (`github.com/truvity/aws-structure/policy`), and the
caller passes it in `Spec.Extra`:

```go
spec.Extra = []boundary.Extra{{
    Name:        "pb@tech-example",       // starts with Spec.ClassPrefix
    Document:    componentDocument,         // policy.Document, the component's statements only
    DelegatedBy: []string{"pb@role-admin"}, // who may attach it; each in Spec.ExtraDelegators
    Delegates:   nil,                       // exact names it may create roles under; empty is a leaf
    Accounts:    nil,                       // empty is every account
}}
```

| Field | Rule |
|---|---|
| `Name` | starts with `Spec.ClassPrefix` and adds to it; no wildcard; at most 128 characters; IAM policy-name characters only; not the name of a built-in boundary, an entry of `Hierarchy`, or another `Extra` |
| `Document` | passes `policy.Document.Validate`; no statement uses a reserved Sid (below) |
| `DelegatedBy` | each name is in `Spec.ExtraDelegators` (default: `Names.RoleAdmin` alone) and is a boundary of the Spec. The delegator's list gets the Extra's exact name, so `RoleAdmin` grows by one ARN (about 45 characters plus the name) per Extra |
| `Delegates` | exact names of boundaries of the Spec (a `Hierarchy` entry or another `Extra`); validated with the rest of the graph, so an undefined name, a pattern and a cycle are refused |
| `Accounts` | optional. With `Spec.Account` set, an Extra that does not name that account is left out together with its edges; `Spec.Account` empty renders every Extra |

`Policies` renders the Extra values after the built-ins, in the order given, and appends the estate's guards to a
copy of each document (the Spec and the Extra are not changed):

1. **A boundary with `Delegates`:** `DenyCreateOrChangeWithoutAllowedBoundary`, which refuses `iam:CreateRole`,
   `iam:CreateUser` and the two put-boundary actions unless the boundary is one of the exact `Delegates`.
2. **A leaf (no `Delegates`):** the same deny without an exception, so a leaf can never mint a role that is not
   bounded, unless the document already denies those four actions for every resource by an explicit `Deny`
   (a `Deny` with a condition counts: the component carved out its own exception). The check is by action name
   and pattern, and does not evaluate IAM. This keeps a component whose document already carries the rule, such
   as the runners' runtime boundary, byte for byte what it was.
3. `DenyBoundaryPolicyEdit` and `NoBoundaryDelete`, as on every built-in.

The three Sids above are reserved: an Extra that uses one is refused. After rendering, `Policies` refuses any
document over IAM's 6,144 characters (`MaxDocumentSize`), parents included: a delegator grows with each Extra it
delegates. `Validate` refuses a spec with `Extra` and no `ClassPrefix`, and with no delegator.

Tests build a leaf and a non-leaf from fixtures, and show that the runners' runtime boundary rendered through an
`Extra` is the document `Names.Grun` renders, as `testdata/grun.json`.

### One admin permission set for the whole organization

Identity Center permission sets are organization-wide, and the customer-managed boundary a set
references is resolved BY NAME in each account, so the policy of that name may differ per account.
`boundary.Spec.OrgAdmin` (`OrgAdminMode`) uses this to make one admin set both the member-account
admin and the organization administrator in the management account. Opt-in: the zero value
(`OrgAdminOff`) renders the admin boundary byte for byte as before.

The admin boundary's destructive list (`DenyDestructiveActions`) is `cloudtrail:DeleteTrail`,
`cloudtrail:StopLogging`, `ec2:DeleteVpc`, `kms:DisableKey` and `kms:ScheduleKeyDeletion`, in every
variant. `route53:DeleteHostedZone` left it in v0.39.0 (decision 0005), and the audit boundary
still denies it.

| `Spec.OrgAdmin` | Where | Admin boundary |
|---|---|---|
| `OrgAdminOff` (`""`) | any (default) | unchanged |
| `OrgAdminMember` | every member account | the default plus `DenyOrganizationAdmin`: `organizations:*`, `account:*`, `sso:*`, `sso-directory:*`, `identitystore:*`, with the carve-outs below |
| `OrgAdminManagement` | the management account | adds `AllowOrganizationAdmin` and `AllowBoundaryPolicyEdit`, drops `DenyBoundaryPolicyEdit`; no longer denies changes to the reserved roles of Identity Center (`aws-reserved/sso.amazonaws.com/*`), see below; keeps the rest of the deny list (service-linked roles, roles and users without a delegated boundary, boundary removal, destructive list, `s3:DeleteBucket` on `pulumi-state-*`) |

In the management account Identity Center provisions a permission set's changes (inline policy, managed
policy attachments, boundary) onto the `AWSReservedSSO_*` roles with the permissions of the caller, so
`OrgAdminManagement` does not deny `iam:PutRolePolicy`, `iam:AttachRolePolicy` and the other role actions
on `role/aws-reserved/sso.amazonaws.com/*`; otherwise a role-admin session could not provision any
permission-set change to that account. In member accounts provisioning goes through the Identity Center
service-linked role, which the boundary does not limit, so `OrgAdminOff` and `OrgAdminMember` keep the deny.
Changes to `role/AWSServiceRoleFor*` stay denied in every variant: provisioning does not edit service-linked
roles, and AWS manages those itself.

In the management account the admin may rewrite the boundary that bounds it, so the admin set there
is equivalent to a full administrator, by design: it is the organization owner.

`sso.OrgAdminInlinePolicy(base)` returns the set's inline policy with the statement `OrganizationAdmin`
(`sso.OrgAdminStatement()`, allow `sso.OrgAdminActions()` on `*`) added to `base`; the caller decides
whether to attach it (`registry.PermissionSet.InlinePolicy`). Nothing attaches it for you.

Effective permission is the identity policy intersected with the boundary (an explicit deny in either
wins). With the admin set (managed policies PowerUserAccess and IAMFullAccess, plus the inline
policy above):

| Action | Management account (`OrgAdminManagement`) | Member account (`OrgAdminMember`) |
|---|---|---|
| `organizations:*`, `account:*`, `sso:*`, `sso-directory:*`, `identitystore:*` | allowed (inline policy and boundary both allow) | denied by the boundary, except the carve-outs below |
| edit or delete a policy named `Spec.Prefix` + `*` (`iam:CreatePolicyVersion`, `DeletePolicy`, ...) | allowed (no boundary-edit deny; IAMFullAccess allows) | denied (`DenyBoundaryPolicyEdit`) |
| `iam:*` | allowed, except the deny list: SSO and service-linked roles, roles and users without a delegated boundary, boundary removal | the same, as today |

Carve-outs of the member deny, the reads that PowerUserAccess (v12) grants outside its `NotAction`
(`iam:*`, `organizations:*`, `account:*`), so the member admin keeps them:
`account:GetAccountInformation`, `account:GetGovCloudAccountInformation`, `account:GetPrimaryEmail`,
`account:ListRegions`, `organizations:DescribeEffectivePolicy`, `organizations:DescribeOrganization`
(`boundary.OrgAdminReadCarveOuts()`). Because IAM cannot deny a service except named actions, the
deny lists action patterns built from AWS's verbs (`organizations:Create*`, ...); an action AWS adds
under a verb the list lacks is not denied until the list gets it. PowerUserAccess also allows
`sso:*`, `sso-directory:*` and `identitystore:*` (they are not in its `NotAction`); the member deny
removes those too. A member account that is a delegated administrator for Identity Center must not
use `OrgAdminMember`.

`pkg/preflight` has no guard on a boundary policy or an inline policy: both are in-place updates, so a
management-variant update needs no waiver. Replacing a permission set is still refused.

### Protected roles: what the non-admin boundaries may not change or pass

The admin forms deny changing the permission-set roles (`DenyChangePermissionsSetsRoles` above) because
their holder is an administrator anyway. A principal under another boundary that holds IAM write
permissions (a deployer permission set with `IAMFullAccess`, the legacy ACK IAM factory) is not, and an
allow-all boundary lets it rewrite the trust or the policy of an administrator role, or hand such a role to
a service, and so become an administrator. These forms therefore deny both, for the roles of
`Spec.ProtectedRolePatterns()`:

| Protected role (`role/...`) | What it is |
|---|---|
| `aws-reserved/*` | the permission-set roles of Identity Center, the admin set's among them |
| `OrganizationAccountAccessRole` | the access role of the organization |
| `AWSControlTowerExecution`, `aws-controltower-*` | Control Tower |
| `AWSCloudFormationStackSetExecutionRole`, `stacksets-exec-*` | CloudFormation StackSets execution |
| `*breakglass*`, `*break-glass*` | break-glass roles |
| `Spec.ProtectedRoles` | the roles the consumer lists itself: the deployer and broker roles of its own pipelines |

The built-ins are `boundary.BuiltinProtectedRolePatterns(partition)`; `Spec.ProtectedRolePatterns()` returns
them followed by `Spec.ProtectedRoles`, which is what the documents carry. An entry of `ProtectedRoles` is
the path and name part of a role ARN (what follows `role/`, no `arn:` prefix, `*` for any run), such as
`pipeline-deployer-*`. `Validate` refuses an empty entry, characters outside IAM's role-path set and `*`, an
entry with no literal part (`*`, `*/*`), which would protect every role and stop all provisioning, and a
repeat of another entry or of a built-in. nil protects the built-ins only. Each entry adds about 60
characters to each of the three documents that carry the list.

The list is by name and path, never by tag, so a principal cannot move a role out of it by tagging it.

| Form | Added | Unchanged and already there |
|---|---|---|
| `Names.RoleDeployer`, `Names.Deploy`, `Names.ACKIAM` (legacy ACK IAM factory) | `DenyChangeProtectedRoles` (`iam:UpdateAssumeRolePolicy`, `PutRolePolicy`, `AttachRolePolicy`, `DetachRolePolicy`, `DeleteRolePolicy`, `PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary`, `UpdateRole`, `UpdateRoleDescription`, `DeleteRole`, `TagRole`, `UntagRole`, and `CreateRole`), `DenyPassProtectedRoles` (`iam:PassRole`) and, only when `Spec.ProtectedPolicies` is set, `DenyChangeProtectedPolicies` (below) | a created role needs one of the delegated boundaries (`DenyCreateOrChangeWithoutAllowedBoundary`, `DenyCreateWithoutAllowedBoundary`), and a boundary policy cannot be edited (`DenyBoundaryPolicyEdit`, on `Spec.Prefix` + `*`, which every boundary name starts with) |
| `Names.CAPA` | `DenyPassProtectedRoles` | its `NotAction` deny of IAM writes, which leaves `iam:PassRole` and `iam:CreateServiceLinkedRole` |
| `Names.EKSAutoNode` | `DenyAllIAMWrite`, the default boundary's: nodes need no IAM write and no `iam:PassRole` | reads |
| every admin form (`Names.Admin`, `Names.RoleAdmin`, in every `OrgAdmin` mode) | nothing: byte for byte as before | |
| the default, viewer and audit forms, the allow lists (ACK controllers, project and employee builders, workload, edge, extras) | nothing | they allow none of these actions on these roles, and tests hold it |

`iam:CreateRole` is in the deny because a pattern may name a role that does not exist yet: a session that
creates it first sets its trust and inherits what other policies grant that name, and the deny of
`DeleteRole` would make that permanent.

A protected role can carry a customer-managed policy, and rewriting that policy escalates the role without
touching it. `Spec.ProtectedPolicies` lists such policies by the path and name part of a policy ARN (what
follows `policy/`, no `arn:` prefix, `*` for any run), such as `pipeline-deployer-*-secrets-*`. When it is
not empty, the three documents above add `DenyChangeProtectedPolicies`: `iam:CreatePolicyVersion`,
`SetDefaultPolicyVersion`, `DeletePolicyVersion`, `DeletePolicy`, `CreatePolicy` (pre-creating a name),
`TagPolicy` and `UntagPolicy` on those policies. nil adds no statement, and the documents are as before
apart from `CreateRole`. `Validate` applies the rules of `ProtectedRoles` (an empty entry, a bad character, a
bare `*`, a repeat) and also refuses an entry that matches a boundary policy of the Spec (the names under
`Spec.Prefix`, and every name of the hierarchy), which `DenyBoundaryPolicyEdit` guards already.
`Spec.ProtectedPolicyPatterns()` returns the ARN patterns.

`OrgAdminManagement` still lets an admin session provision permission sets, because the admin forms do
not carry these denies.

A test reads the library's own source for role names that carry administrator access (the organization
access role, the StackSets execution role, the permission-set roles, break-glass) and fails until each is
matched by the built-ins, so a new strong role name cannot be forgotten.

## `pkg/fleet`

`fleet.Fleet{...}` with `Providers(ctx, prefix, regions)` (`<prefix>-<account>-<region>`),
`Baseline`, `Trail`, `GuardDuty`, `IAM`, `CDKBootstraps`; `fleet.DeployUnits`. Component names are
`baseline-<account>`, `cloudtrail-<account>`, `guardduty-<account>-<region>`, `iam-<account>`,
`iam-root`, `orgunit-<ou>`, `cdkbootstrap-<qualifier>-<account>-<region>`; the IAM boundary providers are
`provider-<account>`, the CDK bootstrap providers `cdkbootstrap-<account>-<region>`.

## `pkg/bootstrap`

Composes the cloud-init user-data of an instance from fragments. Pure Go, no
Pulumi or AWS import. Design: [decisions/0003-bootstrap.md](decisions/0003-bootstrap.md).

```go
p, err := bootstrap.New(bootstrap.Options{
	Lifecycle: &bootstrap.Lifecycle{ASGName: asg, HookName: hook}, // abandon on a failed download
	Objects:   &bootstrap.ObjectStore{Bucket: bucket, Prefix: "appliance"},
})
err = p.Add(
	bootstrap.Compose("base", bootstrap.Package{Name: "jq"}, bootstrap.File{Path: "/etc/app.conf", Content: conf}),
	connector.Fragment("connector", bootstrap.RunAuto), // a UnitFragment
)
r, err := p.Render() // r.UserData, r.Objects (upload them), r.SSMParameters (role policy)
```

| Item | Becomes |
| --- | --- |
| `Package{Name}` | `packages:` (sorted, repeats collapse) |
| `File{Path, Mode, Owner, Content, Encoding, Delivery, Defer}` | `write_files:` entry, or an S3 object fetched at first boot. `Delivery`: `DeliveryAuto` (inline unless the size gates move it), `DeliveryInline`, `DeliveryObject` |
| `Artifact{URL, SHA256, Dest, Mode, Run}` | first-boot download, `sha256sum -c`, install, optionally run; five attempts, then the boot stops |
| `Binary{Name, Dest, PerArch}` | the same, with the build for the instance's `uname -m` (`amd64`, `arm64`) |
| `Unit{Name, Content, DropIn, Enable, Start}` | the unit file (or `<name>.d/10-bootstrap.conf`), one `daemon-reload`, then `systemctl enable`/`start` |
| `SSMSecret{Parameter, Dest, Mode, Owner, Format, Var, Units, FirstBootOnly}` | reads the SecureString into a file under `/run` (dir 0700, file 0600 or 0400), `FormatRaw` or `FormatEnv`, on **every boot** by default (see below); the value is never in the user-data and the name is in `Rendered.SSMParameters` |
| `Step{Name, Phase, Order, Script}` | `runcmd` (`PhaseInstall`, first boot) or `bootcmd` (`PhaseBoot`, every boot, before the network), run by `bash -ec` |

Steps run in (phase, order, registration) order. Generated steps use object
fetch -1000, artifacts and binaries -200, first-boot-only secrets -100, `daemon-reload` -50, the secret loader -40
and unit enable/start 100; a user step defaults to 0. The `set -e` that heads
each list makes a failing step stop the sequence.

Size: `Options.Limit` (hard, default 16384), `Options.SoftLimit` (default
12288), `Options.Gzip` (`GzipAuto`, `GzipNever`, `GzipAlways`). Past the soft
limit the text is gzipped, then `DeliveryAuto` files go to objects largest
first, until the result fits; over the hard limit `Render` fails.
`Object.Key` is `<Prefix>/<Dir>/<sha256>.<ext>` (`Dir` defaults to `config`).
The caller uploads the objects and lets the instance role `s3:GetObject` them.

Refusals: a path or unit written by two fragments; secret material (private
keys, AWS access keys, GitHub, GitLab and Slack tokens) in a file, unit, step
or verbatim text; a non-https, credentialed or presigned download URL; a
download without a lower-case sha256; a secret file outside a directory below
`/run`; `DeliveryObject` without `Options.Objects`; an unsafe path, mode,
owner, package or parameter name.

### Secrets load on every boot

`/run` is empty after every stop and start, and a warm-pool resume is one.
So a secret is loaded on every boot by default. When the plan has an
`SSMSecret` (without `FirstBootOnly`) or a `UnitFragment` with `LoadToken`
under `RunAuto`, the composer writes three kinds of file inline:

- `/usr/local/lib/bootstrap/secrets.sh`: one `bash -e` block per secret, five
  attempts each with growing sleeps, then a `systemctl start --no-block` of
  each `UnitFragment` unit.
- `/etc/systemd/system/bootstrap-secrets.service`: `Type=oneshot`,
  `RemainAfterExit=yes`, `Wants=` and `After=network-online.target`,
  `Before=` the consuming units, `WantedBy=multi-user.target`. A first-boot
  step enables and starts it, after `daemon-reload`.
- `/etc/systemd/system/<unit>.d/20-bootstrap-secrets.conf` for each consumer
  (`SSMSecret.Units`, or the unit of a `UnitFragment`): `Requires=` and
  `After=bootstrap-secrets.service`, so a consumer does not start without its
  secret.

### The lifecycle contract (with `Options.Lifecycle`)

Auto Scaling runs the launch lifecycle hook twice for a warm-pool instance:
at `Warmed:Pending:Wait` when it launches into the pool, and again at
`Pending:Wait` when it leaves the pool and starts. An instance launched
straight into the group has only the second. A plain reboot has neither.
([Use lifecycle hooks with a warm pool](https://docs.aws.amazon.com/autoscaling/ec2/userguide/warm-pool-instance-lifecycle.html).)
cloud-init `runcmd` runs once, so the composer reports on every boot from
systemd units instead:

- **Who completes CONTINUE.** `bootstrap-ready.service` (`ready.sh`), a
  oneshot generated whenever `Options.Lifecycle` is set, enabled on the first
  boot and run on every boot. It is `After=` and `Wants=` the secret loader
  and every unit the plan starts or enables (`Unit{Enable|Start}`,
  `SSMSecret.Units`, a `UnitFragment` under `RunAuto`), so it runs once their
  start jobs have finished. **Ready means:** each of those units is
  `systemctl is-active`. A unit that is not active makes it abandon (below)
  instead of continuing. Units the caller starts some other way
  (`RunManual`, a `Step`) are not waited for; the caller orders its own work
  before, or runs its own `complete-lifecycle-action`.
- **When.** On every boot where a launch action is pending: the first boot
  (into the pool or the group) and the resume from the pool. On a boot where
  none is pending, `complete-lifecycle-action` is refused. Sending CONTINUE is
  best effort: it is tried three times, every error (a missing action
  included) is only written to the journal with AWS's message, and the script
  exits 0. The composer does not parse the error text. A missed CONTINUE on a
  real pending action falls to the hook's `DefaultResult`, so **set the hook's
  `DefaultResult` to `ABANDON`**: then the instance is replaced only when an
  action really was pending. (`pkg/appliance` does.)
- **Failure.** A secret that cannot be loaded or an inactive unit runs `complete-lifecycle-action ... ABANDON`
  and, only if that call is refused (nothing pending), `set-instance-health
  --health-status Unhealthy`. Either way the group replaces the instance. No
  marker file decides which. The generated first-boot download and fetch
  steps ABANDON only (they run only while the first-boot action is pending).
- **IAM.** The instance role needs `autoscaling:CompleteLifecycleAction`
  (on its group), `autoscaling:SetInstanceHealth`, and `ssm:GetParameter` on
  `Rendered.SSMParameters`.

The paths above are
generated: a `File` at one of them is refused. `SSMSecret.FirstBootOnly` is
the opt-in to one load in the first-boot steps (no loader, no `Units`). A
`File` or `Artifact` under `/run` is refused for the same reason; so is a
`UnitFragment` whose `LoadToken` belongs to a unit outside
`/etc/systemd/system/`. A free-form `Step` that writes under `/run` is the
caller's to make `PhaseBoot`.

`UnitFragment{Install, Unit, UnitPath, LoadToken, Start, SSMParameters}` has
the field set of `truvity/edge`'s `instanceconnector.Fragment`.
`.Fragment(name, bootstrap.RunAuto)` runs Install, writes the unit and runs
Start at first boot, and loads the token on every boot as above; `RunManual`
stops after Install and the unit file.

`bootstrap.Verbatim(userData, limit)` returns already-rendered user-data
unchanged (no header, no compression), gated on size and secrets only. It is
the zero-diff first step of adopting the package.

## `pkg/appliance`

The EC2 appliance next to `pkg/bootstrap`: an Auto Scaling group, launch
template, optional warm pool, launch lifecycle hook, least-privilege role,
security group, the plan's S3 objects and optional alarms. Design:
[decisions/0004-appliance.md](decisions/0004-appliance.md).

```go
res := appliance.Names{}.Resolve("router")            // physical names, before the plan is rendered
plan, _ := bootstrap.New(bootstrap.Options{Lifecycle: res.Lifecycle(), Objects: &bootstrap.ObjectStore{Bucket: bucket, Prefix: "router"}})
_ = plan.Add(fragments...)
ud, _ := plan.Render()

a, err := appliance.New(ctx, "router", &appliance.Args{
	UserData: ud,
	Objects:  appliance.ObjectsArgs{Bucket: bucket},
	Image:    appliance.ImageArgs{NameFilter: "al2023-ami-2023.*-kernel-6.1-arm64", Architecture: "arm64"},
	Instance: appliance.InstanceArgs{Type: "t4g.small"},
	Group:    appliance.GroupArgs{SubnetIDs: subnets},
	Hook:     &appliance.HookArgs{},       // ABANDON by default
	WarmPool: &appliance.WarmPoolArgs{},   // optional; needs Hook
	Refresh:  &appliance.RefreshArgs{},    // roll on a launch template change
	Security: appliance.SecurityArgs{VPCID: vpc},
})
```

| Input | Notes |
| --- | --- |
| `Names` | `Base` (default: the logical name), `Group`, `LaunchTemplate`, `Role`, `InstanceProfile`, `Hook` (default `<group>-launch`), `SecurityGroup` (fixed name; default: generated with prefix `<group>-`). `Names.Resolve(name)` returns them, and `.Lifecycle()` is what `bootstrap.Options.Lifecycle` needs. |
| `UserData` | A `*bootstrap.Rendered`: `Plan.Render()` or `bootstrap.Verbatim`. Its `Objects` are uploaded to `Objects.Bucket` (`aws.s3.BucketObjectv2`, AES256 or the given KMS key) and the launch template and group depend on them. |
| `Image` | Exactly one of `ID`, `NameFilter` (+ `Owners`, default `amazon`; `Architecture`) and `SSMParameter`. Resolved at deploy time and pinned in the launch template. |
| `Instance` | `Type`, `HopLimit` (default 1; IMDSv2 is always required), `RootVolume` (encrypted), `PublicIP` (nil: no network interface block), `ExtraSecurityGroupIDs`. |
| `Group` | `Min`/`Max`/`Desired` (default 1), `SubnetIDs`, `HealthCheckType`, `GracePeriodSeconds`, `EnabledMetrics`. |
| `Hook` | nil: none. `Mode` `HookInline` (default, on the group, so it exists before the first launch) or `HookSeparate`; `HeartbeatTimeoutSeconds` (900); `DefaultResult` `ABANDON`, or `CONTINUE` only with `UnsafeDefaultContinue`. |
| `WarmPool`, `Refresh` | nil: none. A warm pool without a hook is refused. |
| `IAM` | `PermissionsBoundary`, `ManagedPolicyARNs`, `PolicyName` (default `appliance`), `SSMParameters`/`ObjectKeys` (extra grants), `Statements`, `StatementsFunc`, `ExtraInlinePolicies`, and `Policy`, which replaces the generated document. |
| `Security` | `VPCID` or `ExistingGroups`; `Style` `RulesInline` (default), `RulesSeparate` (`aws.vpc.*Rule`) or `RulesLegacy` (`aws.ec2.SecurityGroupRule`); `Ingress` (a world-open rule needs `World: true`); `Egress` (nil: allow all; empty slice: none); `DeleteTimeout`. |
| `Alarms` | `ActionARNs`, `OKActionARNs` and `Alarms[]` (`Suffix`, namespace, metric, statistic, comparison, threshold, period); dimensions default to the group. |
| `Contribution` | What `appliance.Collect(modules...)` returns: fragments, statements, parameters, object keys, ingress rules and managed policies from optional modules. `Contribution.AddTo(plan)` feeds the fragments to the plan before rendering. |
| `Compat` | `ComponentType`, `Flat`, `Names` (logical names), `Aliases` (by `Kind`), `ComponentAliases`, `GroupTagsExcludeCommon`. |

The generated policy (`appliance.BootstrapStatements`, `appliance.Document`):
`ssm:GetParameter` on exactly the parameters of `UserData.SSMParameters` and
`IAM.SSMParameters` (Sid `ReadParameters`), `s3:GetObject` on exactly the plan's
object keys (`ReadObjects`) and, with a hook, `autoscaling:CompleteLifecycleAction`
and `autoscaling:SetInstanceHealth` on the group (`OwnGroup`), then the caller's
statements. Lists are sorted and de-duplicated; the JSON field order is fixed.

Logical names, by default (`<name>` is the `New` name): component
`truvity:aws-structure:Appliance` `<name>`; children `<name>` for the role,
instance profile, security group, launch template and group; `<name>-hook`
(separate hook); `<name>-managed-<i>`; `<name>-ingress-<i>[-<j>]` and
`<name>-egress-<i>[-<j>]` (separate rules); `<name>-object-<first 12 of the
sha256>`; `<name>-alarm-<suffix>`. Every one is a `Compat` hook.

Refusals, all at once and before anything is registered: no user-data; objects
without a bucket; not exactly one image source; a bad instance type, hop limit,
group size or name; no subnet; a warm pool without a hook or with a cap below
the group maximum; a `CONTINUE` default without the acknowledgement; a bad
boundary, parameter or object key; a statement with a bare `*` action or no
resource; `IAM.Policy` together with generated grants; an ingress rule open to
the world without `World`; a non-canonical CIDR; a metric alarm on a group
metric that is not enabled; `Flat` with a component type.

### Adopting an existing appliance without a replace

Step A: pass the old user-data through `bootstrap.Verbatim`, the old policy
through `IAM.Policy`, and the old logical names, component type and physical
names through `Compat` and `Names`; the preview is empty. Step B: pass the
composed plan and drop `IAM.Policy`: the launch template gets one new version
(an instance refresh rolls it out) and the role's policy is tightened in
place. `pkg/appliance/statusbox_test.go` proves step A against the resource
set of the status box (`testdata/statusbox-resources.golden.json`).
