package boundary

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/truvity/aws-structure/pkg/cdkbootstrap"
	"github.com/truvity/aws-structure/pkg/registry"
	"github.com/truvity/aws-structure/policy"
)

// Names are the names the caller gives each shape, as they appear in IAM.
//
// The names form two generations that may be used at the same time, so that
// an organization can create the new boundaries beside the old ones, move its
// roles over and delete the old ones later:
//
//   - the legacy shapes: Admin, Deploy, Viewer, Project, Audit, ACKIAM and
//     CAPA. Each is all-or-nothing: leave all seven empty to render none of
//     them;
//   - the role/controller/project shapes: RoleAdmin, RoleDeployer,
//     RoleAuditor, the five ACKController* names, ProjectACK, EmployeeACK and
//     ProjectWorkload. Also all-or-nothing, and they need Spec.ProjectBucketPrefix
//     and Spec.ACK.
//
// Default and EKSAutoNode are shared by both generations and always required.
type Names struct {
	Admin, Deploy, Default, Viewer, Project, Audit string
	// ACKIAM, CAPA and EKSAutoNode are the provisioner boundaries.
	ACKIAM, CAPA, EKSAutoNode string

	// RoleAdmin, RoleDeployer and RoleAuditor are the human boundaries that
	// replace Admin, Deploy and Audit.
	RoleAdmin, RoleDeployer, RoleAuditor string
	// ACKControllerIAM, ACKControllerEKS, ACKControllerS3, ACKControllerKMS and
	// ACKControllerDynamoDB are the boundaries of the ACK controllers' own
	// roles, one per controller.
	ACKControllerIAM, ACKControllerEKS, ACKControllerS3, ACKControllerKMS, ACKControllerDynamoDB string
	// ProjectACK is the boundary of a project's builder role, the role every
	// ACK controller assumes to act for that project's namespaces. EmployeeACK
	// is the same for an employee sandbox. ProjectWorkload bounds the roles a
	// builder creates for the project's pods.
	ProjectACK, EmployeeACK, ProjectWorkload string
	// Grun is the boundary of the roles the self-hosted runners stack
	// (cdk-github-runners) creates; see GrunScope. Optional and independent of
	// both generations: leave it empty to render none. Needs Spec.Grun.
	//
	// Deprecated: declare the boundary as an Extra, with the document the
	// component returns (github.com/truvity/grun/boundary). Kept for one
	// release.
	Grun string
	// EdgeInstallation is the boundary of an edge installation's role: the
	// role of one vendor and one customer that signs session tokens with KMS
	// keys and keeps its state in one DynamoDB table, both found by the
	// installation tag. Optional and independent of both generations: leave
	// it empty to render none. It is a leaf; the caller's Hierarchy names who
	// delegates it.
	EdgeInstallation string
	// EdgeInstallationDeployer is the boundary of the role that makes an edge
	// installation's role, wrapping key and table (see EdgeInstallation): it may
	// create that role only under the EdgeInstallation boundary, so the
	// hierarchy must give it exactly that one delegate, and Names.EdgeInstallation
	// must be set. Optional and independent of both generations: leave it empty
	// to render none.
	EdgeInstallationDeployer string
	// EdgeKeys is the boundary of the role of one vendor's deployer that makes
	// the per-site signing keys of that vendor's edge installations. One
	// document serves every vendor: it reads the role's own tag "vendor". A leaf.
	// Optional and independent of both generations: leave it empty to render
	// none.
	EdgeKeys string
}

// ACKScope names the platform's own ACK-managed resources: what the
// controllers' own roles (not the project builders) may touch. Every value is
// a caller input; the package knows only the shapes.
type ACKScope struct {
	// BuilderRoles are the role-name patterns of the builder roles (project
	// and employee) that every controller may assume and tag a session on,
	// such as "*-builder-*". Required.
	BuilderRoles []string
	// IAMNamespace is the value of the "services.k8s.aws/namespace" tag
	// (ACK's own resource tag) on the roles the IAM controller manages on its
	// own role. Required.
	IAMNamespace string
	// IAMRoleSlugs are the name slugs of those roles: the slug "x" stands for
	// the role names "*-x-*" and "*.x-*" (the dotted shape, whose class
	// follows the dot), and, for the legacy deny, "<cluster>-x-*" and
	// "<cluster>-*.x-*".
	// Required.
	IAMRoleSlugs []string
	// PodIdentityRoleSlugs are further slugs of roles the EKS controller may
	// bind to a pod beside IAMRoleSlugs. Optional.
	PodIdentityRoleSlugs []string
	// Buckets are the bucket-name patterns (no ARN prefix) the S3 controller's
	// own role administers. Required.
	Buckets []string
}

// Entry is one boundary of the hierarchy: whom it may delegate to and which tags
// it requires on a created role.
type Entry struct {
	Name         string
	Delegates    []string
	EnforcesTags []string
}

// Spec configures Policies.
type Spec struct {
	// Partition is the ARN partition. Required.
	Partition string
	// Prefix is what every boundary name starts with, such as "bound@". The
	// documents deny editing any policy named Prefix + "*". Required.
	Prefix string
	// ClassPrefix is what the names of the provisioner boundaries start with
	// (it extends Prefix). The admin boundary delegates to the whole class by
	// one wildcard. Required.
	ClassPrefix string
	Names       Names
	// Hierarchy lists who may delegate to whom. Required: it must contain
	// an entry for each shape that delegates (Names.Admin, Names.Deploy and
	// Names.ACKIAM; Names.RoleAdmin, Names.RoleDeployer,
	// Names.ACKControllerIAM, Names.ProjectACK and Names.EmployeeACK).
	Hierarchy []Entry
	// ProjectBucketPrefix is what the name of every project bucket starts
	// with, before the cluster: "<prefix><cluster>-<project>-<name>". Required
	// for the role/controller/project shapes.
	ProjectBucketPrefix string
	// ACK scopes the controllers' own roles. Required for the
	// role/controller/project shapes.
	ACK ACKScope
	// LegacyProjectNames renders the transition form of the project
	// shapes: ProjectACK and ProjectWorkload also accept the legacy names of
	// roles, policies and buckets ("<cluster>-*<project>-*" and
	// "<prefix><cluster>-*<project>-*"), ProjectACK denies the platform roles
	// those patterns would reach, and RoleDeployer drops its name rule.
	// The final form (false) is the same policy name at a new version, so no
	// role has to be re-attached. EmployeeACK has no legacy names and ignores
	// the flag.
	LegacyProjectNames bool
	// OrgAdmin selects the variant of the admin boundary. The zero value
	// (OrgAdminOff) is the admin boundary every existing caller gets. See
	// OrgAdminMode.
	OrgAdmin OrgAdminMode
	// Grun scopes the Grun boundary. Required when Names.Grun is set.
	//
	// Deprecated: declare the boundary as an Extra, with the document the
	// component returns (github.com/truvity/grun/boundary). Kept for one
	// release.
	Grun GrunScope

	// Extra lists boundaries a component declares as typed documents; see
	// Extra. Optional.
	Extra []Extra
	// ExtraDelegators are the boundaries an Extra may name in DelegatedBy:
	// an allow list, so that a component cannot make itself reachable from a
	// boundary its author chose. Default: Names.RoleAdmin alone.
	ExtraDelegators []string
	// CDKBootstraps are the CDK bootstraps deployed with these boundaries: one
	// per CDK app (qualifier), each carrying the boundary it names as its
	// DeployBoundary, which must be a boundary of this Spec and is normally an
	// Extra with Delegates. The documents are not changed by them; Validate
	// checks them, and pkg/fleet deploys them. Optional.
	CDKBootstraps []cdkbootstrap.Bootstrap
	// Account is the name of the account the documents are rendered for. An
	// Extra whose Accounts is set and does not name it is left out, with its
	// edges. Empty renders every Extra, whatever its Accounts.
	Account string
	// ProtectedRoles are role-name patterns, beside the built-in ones
	// (BuiltinProtectedRolePatterns), of roles the boundaries that write IAM
	// without being admin boundaries may not change or pass: the deployer and
	// broker roles of the caller's own pipelines. Each is the path and name part
	// of a role ARN (what follows "role/", no "arn:" prefix), with "*" for any
	// run, such as "pipeline-deployer-*". Optional: nil protects the built-ins
	// only. Each entry grows three documents by about 60 characters.
	ProtectedRoles []string
	// ProtectedPolicies are customer-managed policy patterns of policies the
	// same boundaries may not change, replace or pre-create: a protected role
	// may carry one, and rewriting it would escalate the role without touching
	// the role. Each is the path and name part of a policy ARN (what follows
	// "policy/", no "arn:" prefix), with "*" for any run, such as
	// "pipeline-deployer-*". It may not match a boundary policy of the Spec
	// (DenyBoundaryPolicyEdit guards those). Optional: nil adds no statement.
	ProtectedPolicies []string
	// EKSAutoNodeRoles are the role-name patterns of the EKS Auto Mode node
	// roles, such as "*-eks-auto-node": the path and name part of a role ARN,
	// with "*" for any run and no "arn:" prefix. Names.EKSAutoNode is worn by
	// the cluster role as well as the node role, and EKS Auto Mode launches
	// nodes as the cluster role: it passes a node role to EC2 and manages the
	// node's instance profile. The boundary lets it pass these roles, to EC2
	// only, and denies every other pass and IAM write. Required.
	EKSAutoNodeRoles []string
	// CustodyPairDataKeys makes Names.ProjectWorkload also admit
	// kms:GenerateDataKey on a shared custody key (AllowKMSSharedCustodyPair):
	// for a workload that keeps its data keys under the pair's symmetric key.
	// It only admits: the key's own policy must name the role and pin its
	// encryption context. False renders the document without it.
	CustodyPairDataKeys bool
}

// legacyNames returns the legacy generation by field name, in a stable order.
func (s *Spec) legacyNames() [][2]string {
	return [][2]string{
		{"Names.Admin", s.Names.Admin}, {"Names.Deploy", s.Names.Deploy}, {"Names.Viewer", s.Names.Viewer},
		{"Names.Project", s.Names.Project}, {"Names.Audit", s.Names.Audit},
		{"Names.ACKIAM", s.Names.ACKIAM}, {"Names.CAPA", s.Names.CAPA},
	}
}

// currentNames returns the role/controller/project generation by field name,
// in the order Policies renders it.
func (s *Spec) currentNames() [][2]string {
	return [][2]string{
		{"Names.RoleAdmin", s.Names.RoleAdmin}, {"Names.RoleDeployer", s.Names.RoleDeployer},
		{"Names.RoleAuditor", s.Names.RoleAuditor},
		{"Names.ACKControllerIAM", s.Names.ACKControllerIAM}, {"Names.ACKControllerEKS", s.Names.ACKControllerEKS},
		{"Names.ACKControllerS3", s.Names.ACKControllerS3}, {"Names.ACKControllerKMS", s.Names.ACKControllerKMS},
		{"Names.ACKControllerDynamoDB", s.Names.ACKControllerDynamoDB},
		{"Names.ProjectACK", s.Names.ProjectACK}, {"Names.EmployeeACK", s.Names.EmployeeACK},
		{"Names.ProjectWorkload", s.Names.ProjectWorkload},
	}
}

func anySet(group [][2]string) bool {
	for _, n := range group {
		if n[1] != "" {
			return true
		}
	}

	return false
}

// hasLegacy and hasCurrent report which generation of shapes is rendered.
func (s *Spec) hasLegacy() bool  { return anySet(s.legacyNames()) }
func (s *Spec) hasCurrent() bool { return anySet(s.currentNames()) }

// Validate reports every problem with s at once, or returns nil.
func (s *Spec) Validate() error {
	var errs []error

	for name, v := range map[string]string{
		"Partition": s.Partition, "Prefix": s.Prefix,
		"Names.Default": s.Names.Default, "Names.EKSAutoNode": s.Names.EKSAutoNode,
	} {
		if v == "" {
			errs = append(errs, fmt.Errorf("spec: %s is empty", name))
		}
	}

	if !s.hasLegacy() && !s.hasCurrent() {
		errs = append(errs, errors.New("spec: no shape is named: set the legacy names (Names.Admin, ...) or the role names (Names.RoleAdmin, ...)"))
	}

	hier := s.hierarchy()

	have := map[string]bool{}
	for _, e := range hier {
		have[e.Name] = true
	}

	var needEntries []string

	if s.hasLegacy() {
		for _, n := range s.legacyNames() {
			if n[1] == "" {
				errs = append(errs, fmt.Errorf("spec: %s is empty", n[0]))
			}
		}

		if s.ClassPrefix == "" {
			errs = append(errs, errors.New("spec: ClassPrefix is empty"))
		} else if !strings.HasPrefix(s.ClassPrefix, s.Prefix) {
			errs = append(errs, fmt.Errorf("spec: ClassPrefix %q does not extend Prefix %q", s.ClassPrefix, s.Prefix))
		}

		needEntries = append(needEntries, s.Names.Admin, s.Names.Deploy, s.Names.ACKIAM)
	}

	if s.hasCurrent() {
		for _, n := range s.currentNames() {
			if n[1] == "" {
				errs = append(errs, fmt.Errorf("spec: %s is empty", n[0]))
			}
		}

		errs = append(errs, s.validateCurrent()...)

		needEntries = append(needEntries, s.Names.RoleAdmin, s.Names.RoleDeployer, s.Names.ACKControllerIAM,
			s.Names.ProjectACK, s.Names.EmployeeACK)
	}

	if s.Names.Grun != "" {
		needEntries = append(needEntries, s.Names.Grun)
	}

	if s.Names.EdgeInstallationDeployer != "" {
		needEntries = append(needEntries, s.Names.EdgeInstallationDeployer)

		if s.Names.EdgeInstallation == "" {
			errs = append(errs, errors.New("spec: Names.EdgeInstallationDeployer needs Names.EdgeInstallation, the boundary it delegates"))
		}
	}

	errs = append(errs, s.validateEKSAutoNodeRoles()...)
	errs = append(errs, s.validateProtectedRoles()...)
	errs = append(errs, s.validateProtectedPolicies()...)
	errs = append(errs, s.validateGrun()...)
	errs = append(errs, s.validateExtras()...)
	errs = append(errs, s.validateCDKBootstraps()...)

	for _, n := range needEntries {
		if n != "" && !have[n] {
			errs = append(errs, fmt.Errorf("spec: Hierarchy has no entry for %q", n))
		}
	}

	errs = append(errs, s.validateDistinctNames()...)
	errs = append(errs, s.validateHierarchy()...)

	return errors.Join(errs...)
}

// validateCurrent checks the inputs only the role/controller/project shapes
// use.
func (s *Spec) validateCurrent() []error {
	var errs []error

	if s.ProjectBucketPrefix == "" {
		errs = append(errs, errors.New("spec: ProjectBucketPrefix is empty"))
	}

	if s.ACK.IAMNamespace == "" {
		errs = append(errs, errors.New("spec: ACK.IAMNamespace is empty"))
	}

	for name, v := range map[string][]string{
		"ACK.BuilderRoles": s.ACK.BuilderRoles, "ACK.IAMRoleSlugs": s.ACK.IAMRoleSlugs,
		"ACK.PodIdentityRoleSlugs": s.ACK.PodIdentityRoleSlugs, "ACK.Buckets": s.ACK.Buckets,
	} {
		if len(v) == 0 && name != "ACK.PodIdentityRoleSlugs" {
			errs = append(errs, fmt.Errorf("spec: %s is empty", name))
		}

		for _, x := range v {
			if x == "" {
				errs = append(errs, fmt.Errorf("spec: %s has an empty entry", name))
			}
		}
	}

	return errs
}

// validateDistinctNames refuses one name given to two shapes: two documents of
// one name cannot both be created.
func (s *Spec) validateDistinctNames() []error {
	var errs []error

	seen := map[string]string{}

	all := append([][2]string{{"Names.Default", s.Names.Default}, {"Names.EKSAutoNode", s.Names.EKSAutoNode}, {"Names.Grun", s.Names.Grun},
		{"Names.EdgeInstallation", s.Names.EdgeInstallation}, {"Names.EdgeInstallationDeployer", s.Names.EdgeInstallationDeployer},
		{"Names.EdgeKeys", s.Names.EdgeKeys}},
		append(s.legacyNames(), s.currentNames()...)...)

	extras := s.extras()
	for i := range extras {
		all = append(all, [2]string{"Extra " + extras[i].Name, extras[i].Name})
	}

	for _, n := range all {
		if n[1] == "" {
			continue
		}

		if prev, ok := seen[n[1]]; ok {
			errs = append(errs, fmt.Errorf("spec: %s and %s are both named %q", prev, n[0], n[1]))

			continue
		}

		seen[n[1]] = n[0]
	}

	return errs
}

// leaves returns the boundaries that delegate to nothing.
func (s *Spec) leaves() map[string]bool {
	leaves := map[string]bool{
		s.Names.Default: true, s.Names.Project: true, s.Names.Audit: true,
		s.Names.RoleAuditor: true, s.Names.ProjectWorkload: true,
		s.Names.ACKControllerEKS: true, s.Names.ACKControllerS3: true,
		s.Names.ACKControllerKMS: true, s.Names.ACKControllerDynamoDB: true,
		s.Names.Grun: true, s.Names.EdgeInstallation: true, s.Names.EdgeKeys: true,
	}
	delete(leaves, "") // an empty name is reported by the required-names check

	extras := s.extras()
	for i := range extras {
		if len(extras[i].Delegates) == 0 {
			leaves[extras[i].Name] = true
		}
	}

	return leaves
}

// validateHierarchy checks the delegation graph: every delegate is an entry of
// the hierarchy and a name, not a pattern, the leaf shapes delegate to
// nothing, the builders (ProjectACK, EmployeeACK) delegate to exactly
// ProjectWorkload, and no boundary can reach itself through its delegates.
func (s *Spec) validateHierarchy() []error {
	var errs []error

	hier := s.hierarchy()

	adj := make(map[string][]string, len(hier))
	for _, e := range hier {
		adj[e.Name] = e.Delegates
	}

	leaves := s.leaves()
	undefined := false

	for _, e := range hier {
		if strings.ContainsAny(e.Name, "*?") {
			errs = append(errs, fmt.Errorf("spec: boundary name %q is a pattern: boundaries are named exactly", e.Name))
		}

		for _, d := range e.Delegates {
			if strings.ContainsAny(d, "*?") {
				errs = append(errs, fmt.Errorf("spec: boundary %q delegates to the pattern %q: delegates are exact names", e.Name, d))
			}

			if _, ok := adj[d]; !ok {
				undefined = true

				errs = append(errs, fmt.Errorf("spec: boundary %q delegates to undefined boundary %q", e.Name, d))
			}
		}

		if leaves[e.Name] && len(e.Delegates) > 0 {
			errs = append(errs, fmt.Errorf("spec: leaf boundary %q must not have delegates", e.Name))
		}

		if e.Name != "" && (e.Name == s.Names.ACKControllerIAM || e.Name == s.Names.RoleDeployer) && len(e.Delegates) == 0 {
			errs = append(errs, fmt.Errorf("spec: boundary %q must delegate to at least one boundary", e.Name))
		}

		if e.Name != "" && e.Name == s.Names.EdgeInstallationDeployer &&
			(len(e.Delegates) != 1 || e.Delegates[0] != s.Names.EdgeInstallation) {
			errs = append(errs, fmt.Errorf("spec: edge installation deployer boundary %q must delegate to exactly %q, got %v",
				e.Name, s.Names.EdgeInstallation, e.Delegates))
		}

		if s.isBuilder(e.Name) && (len(e.Delegates) != 1 || e.Delegates[0] != s.Names.ProjectWorkload) {
			errs = append(errs, fmt.Errorf("spec: builder boundary %q must delegate to exactly %q, got %v",
				e.Name, s.Names.ProjectWorkload, e.Delegates))
		}
	}

	if undefined {
		return errs
	}

	const (
		white = iota
		gray
		black
	)

	colors := make(map[string]int, len(adj))

	var visit func(name string, path []string) error

	visit = func(name string, path []string) error {
		colors[name] = gray
		path = append(path, name)

		for _, target := range adj[name] {
			switch colors[target] {
			case gray:
				return fmt.Errorf("spec: boundary hierarchy cycle: %s", strings.Join(append(path, target), " -> "))
			case white:
				if err := visit(target, path); err != nil {
					return err
				}
			}
		}

		colors[name] = black

		return nil
	}

	for _, e := range hier {
		if colors[e.Name] == white {
			if err := visit(e.Name, nil); err != nil {
				errs = append(errs, err)

				break
			}
		}
	}

	return errs
}

// isBuilder reports whether name is a builder boundary: a role that creates
// other roles for a project or an employee sandbox.
func (s *Spec) isBuilder(name string) bool {
	return name != "" && (name == s.Names.ProjectACK || name == s.Names.EmployeeACK)
}

// arn is the ARN pattern of a boundary policy of any account.
func (s *Spec) arn(name string) string {
	return fmt.Sprintf("arn:%s:iam::*:policy/%s", s.Partition, name)
}

// DelegateARNs returns the ARN patterns of the boundaries name may attach, or
// nil for a leaf.
//
// The legacy admin boundary (Names.Admin) also names itself and replaces its
// delegates of the provisioner class with one wildcard (the root boundary may
// delegate to any of them, present or future). The role admin boundary
// (Names.RoleAdmin) names itself and its delegates, every one by its exact
// name, and no wildcard: adding a boundary to the hierarchy is a reviewed edit
// of the document.
func (s *Spec) DelegateARNs(name string) []string {
	var delegates []string

	hier := s.hierarchy()

	for _, e := range hier {
		if e.Name != name {
			continue
		}

		for _, d := range e.Delegates {
			delegates = append(delegates, s.arn(d))
		}
	}

	if len(delegates) == 0 {
		return nil
	}

	if name == s.Names.RoleAdmin && name != "" {
		self := s.arn(name)
		if slices.Contains(delegates, self) {
			return delegates
		}

		return append([]string{self}, delegates...)
	}

	if name != s.Names.Admin || name == "" {
		return delegates
	}

	arns := []string{s.arn(s.Names.Admin)}
	arns = append(arns, delegates...)

	classARN := s.arn(s.ClassPrefix)
	wildcard := s.arn(s.ClassPrefix + "*")

	var out []string

	wildcarded := false

	for _, a := range arns {
		if len(a) > len(classARN) && strings.HasPrefix(a, classARN) {
			if !wildcarded {
				out = append(out, wildcard)
				wildcarded = true
			}

			continue
		}

		out = append(out, a)
	}

	return out
}

// EnforcedTags returns the tags a boundary requires on a created role.
func (s *Spec) EnforcedTags(name string) []string {
	for _, e := range s.hierarchy() {
		if e.Name == name {
			return e.EnforcesTags
		}
	}

	return nil
}

const (
	allow = policy.Allow
	deny  = policy.Deny

	sidAllowAll         = "AllowAll"
	sidDenyBoundaryEdit = "DenyBoundaryPolicyEdit"
	sidNoBoundaryDelete = "NoBoundaryDelete"

	sidDenyChangeProtectedRoles = "DenyChangeProtectedRoles"
	sidDenyPassProtectedRoles   = "DenyPassProtectedRoles"

	sidDenyChangeProtectedPolicies = "DenyChangeProtectedPolicies"

	actionCreateRole        = "iam:CreateRole"
	actionPutRoleBoundary   = "iam:PutRolePermissionsBoundary"
	actionCreateUser        = "iam:CreateUser"
	actionPutUserBoundary   = "iam:PutUserPermissionsBoundary"
	condStringNotLike       = "StringNotLike"
	condStringEquals        = "StringEquals"
	condPermissionsBoundary = "iam:PermissionsBoundary"
)

// star is the one-element list "*".
func star() []string { return []string{"*"} }

// cond is a condition with one or more values; a single value is written as a
// bare string.
func cond(operator, key string, values ...string) policy.Condition {
	return policy.Condition{Operator: operator, Key: key, Values: values}
}

// condList is cond with the values kept an array even when there is one.
func condList(operator, key string, values []string) policy.Condition {
	return policy.Condition{Operator: operator, Key: key, Values: values, Array: true}
}

func allowAll() policy.Statement {
	return policy.Statement{Sid: sidAllowAll, Effect: allow, Action: star(), Resource: star()}
}

// builtinProtectedRoleNames are the role-name patterns (after "role/", so a path
// is part of the pattern) of the roles AWS and the organization make. See
// BuiltinProtectedRolePatterns.
var builtinProtectedRoleNames = []string{
	"aws-reserved/*",
	"OrganizationAccountAccessRole",
	"AWSControlTowerExecution",
	"aws-controltower-*",
	"AWSCloudFormationStackSetExecutionRole",
	"stacksets-exec-*",
	"*breakglass*",
	"*break-glass*",
}

func protectedARNs(partition string, names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, fmt.Sprintf("arn:%s:iam::*:role/%s", partition, n))
	}

	return out
}

// BuiltinProtectedRolePatterns returns the ARN patterns of the protected roles
// every Spec has, in a partition: the roles that carry, or can mint,
// administrator access to an account, or are the way back into it, and that AWS
// or the organization make. They are named by name and path, never by a tag, so
// no principal can move a role out of the list by tagging it.
//
//   - the roles Identity Center reserves for permission sets (path
//     /aws-reserved/), the administrator set's among them;
//   - the access role of the organization, the Control Tower roles and the
//     StackSets execution roles;
//   - the break-glass roles, by name.
//
// The deployer and broker roles of the consumer's own pipelines are not in it:
// they are named by the consumer in Spec.ProtectedRoles, and Spec.ProtectedRolePatterns
// returns both.
func BuiltinProtectedRolePatterns(partition string) []string {
	return protectedARNs(partition, builtinProtectedRoleNames)
}

// ProtectedRolePatterns returns the ARN patterns of the protected roles of the
// Spec: the built-ins (BuiltinProtectedRolePatterns) then Spec.ProtectedRoles.
//
// Every boundary that has an allow-all grant and may write IAM without being an
// admin boundary (the deployer, the legacy ACK IAM factory) denies changing
// these roles (DenyChangeProtectedRoles) and passing them; the CAPA boundary
// denies passing them. The admin boundaries do not use the list: they are
// administrators by design and keep their own deny of the permission-set
// roles. The allow-list boundaries never allow these roles; a test holds
// that.
//
// The list is the single source of both the documents and their tests. A role
// of the same name outside this list is not protected; the library's own
// strong role names are checked against the built-ins by a test.
func (s *Spec) ProtectedRolePatterns() []string {
	return protectedARNs(s.Partition, append(slices.Clone(builtinProtectedRoleNames), s.ProtectedRoles...))
}

var protectedRoleNameRE = regexp.MustCompile(`^[A-Za-z0-9+=,.@_/*-]+$`)

// validateEKSAutoNodeRoles checks the node-role patterns the EKS Auto Mode
// boundary lets its wearers pass. Without one the cluster role could pass no
// node role, and no cluster could launch a node.
func (s *Spec) validateEKSAutoNodeRoles() []error {
	if len(s.EKSAutoNodeRoles) == 0 {
		return []error{errors.New("spec: EKSAutoNodeRoles is empty: the cluster role wears Names.EKSAutoNode and must pass a node role to launch a node")}
	}

	var errs []error

	seen := map[string]bool{}

	for i, n := range s.EKSAutoNodeRoles {
		switch {
		case n == "":
			errs = append(errs, fmt.Errorf("spec: EKSAutoNodeRoles[%d] is empty", i))
		case !protectedRoleNameRE.MatchString(n):
			errs = append(errs, fmt.Errorf(
				"spec: EKSAutoNodeRoles[%d] %q is not a role path and name: use letters, digits, + = , . @ _ - / and * only, with no \"arn:\" prefix", i, n))
		case strings.Trim(n, "*/") == "":
			errs = append(errs, fmt.Errorf("spec: EKSAutoNodeRoles[%d] %q names every role: it needs a literal part", i, n))
		case seen[n]:
			errs = append(errs, fmt.Errorf("spec: EKSAutoNodeRoles[%d] %q repeats an earlier entry", i, n))
		}

		seen[n] = true
	}

	return errs
}

// validateProtectedRoles checks Spec.ProtectedRoles: each entry is the path and
// name part of a role ARN in IAM's character set with "*", with at least one
// character that is not "*" or "/" (a bare "*" would protect every role and
// stop all provisioning), and none repeats another or a built-in.
func (s *Spec) validateProtectedRoles() []error {
	var errs []error

	seen := map[string]bool{}
	for _, n := range builtinProtectedRoleNames {
		seen[n] = true
	}

	for i, n := range s.ProtectedRoles {
		switch {
		case n == "":
			errs = append(errs, fmt.Errorf("spec: ProtectedRoles[%d] is empty", i))
		case !protectedRoleNameRE.MatchString(n):
			errs = append(errs, fmt.Errorf(
				"spec: ProtectedRoles[%d] %q is not a role path and name: use letters, digits, + = , . @ _ - / and * only, with no \"arn:\" prefix", i, n))
		case strings.Trim(n, "*/") == "":
			errs = append(errs, fmt.Errorf("spec: ProtectedRoles[%d] %q names every role: it needs a literal part", i, n))
		case seen[n]:
			errs = append(errs, fmt.Errorf("spec: ProtectedRoles[%d] %q repeats a built-in or an earlier entry", i, n))
		}

		seen[n] = true
	}

	return errs
}

// denyChangeProtectedRoles denies every action that changes a role, or its
// trust, permissions, boundary or tags, on the protected roles. A principal
// that holds IAM write permissions (a deployer permission set with
// IAMFullAccess, the ACK IAM controller of the legacy shape) could otherwise
// rewrite the trust or the policy of an administrator role and become one.
//
// iam:CreateRole is listed because a pattern may name a role that does not
// exist yet: a session that creates it first sets its trust and inherits what
// other policies grant that name, and the deny of DeleteRole would make it
// permanent.
func (s *Spec) denyChangeProtectedRoles() policy.Statement {
	return policy.Statement{
		Sid:    sidDenyChangeProtectedRoles,
		Effect: deny,
		Action: []string{
			"iam:AttachRolePolicy", actionCreateRole, "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
			"iam:DetachRolePolicy", actionPutRoleBoundary, "iam:PutRolePolicy", "iam:TagRole", "iam:UntagRole",
			"iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription",
		},
		Resource: s.ProtectedRolePatterns(),
	}
}

// ProtectedPolicyPatterns returns the ARN patterns of the protected
// customer-managed policies of the Spec (Spec.ProtectedPolicies), as a fresh
// slice; nil when there are none.
func (s *Spec) ProtectedPolicyPatterns() []string {
	if len(s.ProtectedPolicies) == 0 {
		return nil
	}

	out := make([]string, 0, len(s.ProtectedPolicies))
	for _, n := range s.ProtectedPolicies {
		out = append(out, fmt.Sprintf("arn:%s:iam::*:policy/%s", s.Partition, n))
	}

	return out
}

// validateProtectedPolicies checks Spec.ProtectedPolicies by the rules of
// ProtectedRoles, and refuses an entry that matches a boundary policy of the
// Spec (DenyBoundaryPolicyEdit guards those).
func (s *Spec) validateProtectedPolicies() []error {
	var errs []error

	boundaries := []string{s.Prefix + "x"}
	for n := range s.builtinNames() {
		boundaries = append(boundaries, n)
	}

	for _, e := range s.hierarchy() {
		boundaries = append(boundaries, e.Name)
	}

	seen := map[string]bool{}

	for i, n := range s.ProtectedPolicies {
		switch {
		case n == "":
			errs = append(errs, fmt.Errorf("spec: ProtectedPolicies[%d] is empty", i))
		case !protectedRoleNameRE.MatchString(n):
			errs = append(errs, fmt.Errorf(
				"spec: ProtectedPolicies[%d] %q is not a policy path and name: use letters, digits, + = , . @ _ - / and * only, with no \"arn:\" prefix", i, n))
		case strings.Trim(n, "*/") == "":
			errs = append(errs, fmt.Errorf("spec: ProtectedPolicies[%d] %q names every policy: it needs a literal part", i, n))
		case seen[n]:
			errs = append(errs, fmt.Errorf("spec: ProtectedPolicies[%d] %q repeats an earlier entry", i, n))
		case slices.ContainsFunc(boundaries, func(b string) bool { return globMatch(n, b) }):
			errs = append(errs, fmt.Errorf(
				"spec: ProtectedPolicies[%d] %q matches a boundary policy (names under %q): DenyBoundaryPolicyEdit guards those", i, n, s.Prefix))
		}

		seen[n] = true
	}

	return errs
}

// denyChangeProtectedPolicies denies changing, replacing or pre-creating the
// protected customer-managed policies. A protected role may carry one, and
// rewriting the policy would escalate the role without touching it.
func (s *Spec) denyChangeProtectedPolicies() policy.Statement {
	return policy.Statement{
		Sid:    sidDenyChangeProtectedPolicies,
		Effect: deny,
		Action: []string{
			"iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
			"iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
		},
		Resource: s.ProtectedPolicyPatterns(),
	}
}

// denyProtected is the statements of the boundaries that write IAM and are not
// admin boundaries: no change of a protected role, no pass of one, and, when the
// Spec lists protected policies, no change of those.
func (s *Spec) denyProtected() []policy.Statement {
	out := []policy.Statement{s.denyChangeProtectedRoles(), s.denyPassProtectedRoles()}
	if len(s.ProtectedPolicies) > 0 {
		out = append(out, s.denyChangeProtectedPolicies())
	}

	return out
}

// denyPassProtectedRoles denies passing a protected role to a service, which
// would run a service with the role's permissions.
func (s *Spec) denyPassProtectedRoles() policy.Statement {
	return policy.Statement{
		Sid:      sidDenyPassProtectedRoles,
		Effect:   deny,
		Action:   []string{"iam:PassRole"},
		Resource: s.ProtectedRolePatterns(),
	}
}

// denyAllIAMWrite is the deny of every IAM write, a PassRole among them. Reads
// stay allowed.
func denyAllIAMWrite() policy.Statement {
	return policy.Statement{Sid: "DenyAllIAMWrite", Effect: deny, Action: iamWriteDenied, Resource: star()}
}

// guardDenyBoundaryEdit is the statement that stops any edit of a boundary
// policy; denyBoundaryEdit is it for this spec's boundaries. The resource stays
// a one-element array: every document rendered so far carries it that way.
func guardDenyBoundaryEdit(boundaryARNs ...string) policy.Statement {
	return policy.Statement{
		Sid:    sidDenyBoundaryEdit,
		Effect: deny,
		Action: []string{
			"iam:CreatePolicyVersion",
			"iam:DeletePolicy",
			"iam:DeletePolicyVersion",
			"iam:SetDefaultPolicyVersion",
		},
		Resource: boundaryARNs,
		Arrays:   policy.ArrayResource,
	}
}

func (s *Spec) denyBoundaryEdit() policy.Statement {
	return guardDenyBoundaryEdit(s.arn(s.Prefix + "*"))
}

func noBoundaryDelete() policy.Statement {
	return policy.Statement{
		Sid:      sidNoBoundaryDelete,
		Effect:   deny,
		Action:   []string{"iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"},
		Resource: star(),
	}
}

// denyWithoutBoundary denies creating a role or user, and putting a boundary
// on one, under any boundary but those matching allowed. The list stays an
// array even for one value, as in every document rendered so far.
func denyWithoutBoundary(sid string, allowed []string) policy.Statement {
	return policy.Statement{
		Sid:    sid,
		Effect: deny,
		Action: []string{
			actionCreateRole,
			actionPutRoleBoundary,
			actionCreateUser,
			actionPutUserBoundary,
		},
		Resource:  star(),
		Condition: []policy.Condition{condList(condStringNotLike, condPermissionsBoundary, allowed)},
	}
}

var iamWriteDenied = []string{
	"iam:Create*", "iam:Delete*", "iam:Put*", "iam:Update*", "iam:Attach*", "iam:Detach*", "iam:Add*",
	"iam:Remove*", "iam:Set*", "iam:Tag*", "iam:Untag*", "iam:Upload*", "iam:Enable*", "iam:Disable*",
	"iam:Resync*", "iam:Pass*", "iam:Deactivate*", "iam:Generate*",
}

// destructiveActions are denied by the audit boundary, which allows
// everything else.
var destructiveActions = []string{
	"cloudtrail:DeleteTrail",
	"cloudtrail:StopLogging",
	"ec2:DeleteVpc",
	"kms:DisableKey",
	"kms:ScheduleKeyDeletion",
	"route53:DeleteHostedZone",
}

// adminDestructiveActions are denied by the admin boundary: destructiveActions
// less route53:DeleteHostedZone. Route 53 has no condition key on that action,
// so a deny of it cannot be narrowed and refuses every replacement of a zone;
// pkg/dns protects the zones instead (docs/decisions/0005-hosted-zone-delete.md).
var adminDestructiveActions = []string{
	"cloudtrail:DeleteTrail",
	"cloudtrail:StopLogging",
	"ec2:DeleteVpc",
	"kms:DisableKey",
	"kms:ScheduleKeyDeletion",
}

// marshal renders the statements as the policy document of the boundary name,
// in the policy module's canonical form. It does not validate: a spec the
// package has always rendered (a delegating boundary with no delegate renders
// an empty condition) renders as before; Spec.Validate is the check of a spec.
func marshal(name string, stmts []policy.Statement) (string, error) {
	b, err := policy.Document{Version: policy.Version, Statement: stmts}.MarshalJSON()
	if err != nil {
		return "", fmt.Errorf("marshal %s policy: %w", name, err)
	}

	return string(b), nil
}

func (s *Spec) admin() (string, error) { return s.adminAs(s.Names.Admin) }

// roleAdmin is the admin boundary under the role name: the same document, its
// delegation list exact (see DelegateARNs).
func (s *Spec) roleAdmin() (string, error) { return s.adminAs(s.Names.RoleAdmin) }

func (s *Spec) adminAs(name string) (string, error) {
	stmts := []policy.Statement{
		allowAll(),
	}

	if s.OrgAdmin == OrgAdminManagement {
		stmts = append(stmts, s.allowOrgAdmin(), s.allowBoundaryEdit())
	}

	stmts = append(stmts,
		policy.Statement{
			Sid:    "DenyChangePermissionsSetsRoles",
			Effect: deny,
			Action: []string{
				"iam:AttachRolePolicy", actionCreateRole, "iam:DeleteRole", "iam:DeleteRolePolicy",
				"iam:DetachRolePolicy", actionPutRoleBoundary, "iam:PutRolePolicy", "iam:TagRole",
				"iam:UntagRole", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription",
			},
			Resource: s.denyPermissionSetRoleResources(),
		},
		denyWithoutBoundary("DenyCreateOrChangeWithoutBoundary", s.DelegateARNs(name)),
	)

	if s.OrgAdmin != OrgAdminManagement {
		stmts = append(stmts, s.denyBoundaryEdit())
	}

	stmts = append(stmts,
		noBoundaryDelete(),
		policy.Statement{Sid: "DenyDestructiveActions", Effect: deny, Action: adminDestructiveActions, Resource: star()},
		policy.Statement{
			Sid: "DenyDeletePulumiStateBuckets", Effect: deny, Action: []string{"s3:DeleteBucket"},
			Resource: []string{fmt.Sprintf("arn:%s:s3:::pulumi-state-*", s.Partition)},
		},
	)

	if s.OrgAdmin == OrgAdminMember {
		stmts = append(stmts, denyOrgAdmin())
	}

	return marshal(name, stmts)
}

func (s *Spec) viewer() (string, error) {
	return marshal(s.Names.Default, []policy.Statement{
		allowAll(),
		denyAllIAMWrite(),
	})
}

// ackIAM is an IAM role factory: everything, but a role it creates must carry
// one of its delegated boundaries, and it may not change or pass a protected
// role (ProtectedRolePatterns).
func (s *Spec) ackIAM() (string, error) {
	stmts := []policy.Statement{
		allowAll(),
		denyWithoutBoundary("DenyCreateWithoutAllowedBoundary", s.DelegateARNs(s.Names.ACKIAM)),
		s.denyBoundaryEdit(),
		noBoundaryDelete(),
	}

	return marshal(s.Names.ACKIAM, append(stmts, s.denyProtected()...))
}

// capa allows everything plus the IAM actions provisioning needs, with NotAction:
// an explicit Deny always wins over an Allow, so exceptions are carved out of
// the deny instead of allowed separately. It may pass roles, but not a
// protected role (ProtectedRolePatterns).
func (s *Spec) capa() (string, error) {
	return marshal(s.Names.CAPA, []policy.Statement{
		allowAll(),
		{
			Sid:    "DenyIAMWriteExceptAllowed",
			Effect: deny,
			NotAction: []string{
				"iam:PassRole", "iam:CreateServiceLinkedRole", "iam:Get*", "iam:List*",
				"iam:SimulateCustomPolicy", "iam:SimulatePrincipalPolicy", "sts:*",
			},
			Resource: []string{fmt.Sprintf("arn:%s:iam::*:*", s.Partition)},
		},
		s.denyPassProtectedRoles(),
	})
}

// eksAutoNodeInstanceProfileActions are the instance-profile writes the
// boundary leaves to EKS Auto Mode, on its own profiles ("instance-profile/eks*")
// only. AWS's AmazonEKSComputePolicy grants the cluster role one of them
// (AddRoleToInstanceProfile); the boundary is a ceiling, and keeps the rest so
// that a later version of that policy does not stop node launches again.
var eksAutoNodeInstanceProfileActions = []string{
	"iam:AddRoleToInstanceProfile", "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile",
	"iam:RemoveRoleFromInstanceProfile", "iam:TagInstanceProfile", "iam:UntagInstanceProfile",
}

// eksAutoNode is the boundary of EKS Auto Mode's roles. Two roles wear it: the
// node role, which needs no IAM write, and the cluster role, which launches
// the nodes: it passes a node role to EC2 (RunInstances, CreateFleet) and
// makes, tags and fills the node's instance profile, all under AWS's
// AmazonEKSComputePolicy. The boundary allows everything but IAM writes, and
// of those only:
//
//   - iam:PassRole of a node role (Spec.EKSAutoNodeRoles), to EC2 only, as
//     AmazonEKSComputePolicy grants it (iam:PassedToService ec2.amazonaws.com,
//     or ec2.amazonaws.com.cn);
//   - the instance-profile writes, on Auto Mode's own profiles
//     ("instance-profile/eks*");
//   - iam:CreateServiceLinkedRole, for EC2 Spot and Elastic Load Balancing
//     only, as the cluster role's AWS policies grant it.
//
// The account-level IAM writes, which IAM evaluates on "*", are denied by name
// (accountLevelIAMWrites), as DenyAllIAMWrite denied them. A boundary that
// denies the pass (DenyAllIAMWrite's iam:Pass*) stops every cluster from
// launching a node.
func (s *Spec) eksAutoNode() (string, error) {
	nodeRoles := make([]string, 0, len(s.EKSAutoNodeRoles))
	for _, n := range s.EKSAutoNodeRoles {
		nodeRoles = append(nodeRoles, fmt.Sprintf("arn:%s:iam::*:role/%s", s.Partition, n))
	}

	return marshal(s.Names.EKSAutoNode, []policy.Statement{
		allowAll(),
		{
			Sid:    "DenyIAMWriteExceptAutoMode",
			Effect: deny,
			NotAction: append([]string{"iam:PassRole", "iam:CreateServiceLinkedRole"}, append(eksAutoNodeInstanceProfileActions,
				"iam:Get*", "iam:List*", "iam:SimulateCustomPolicy", "iam:SimulatePrincipalPolicy", "sts:*")...),
			Resource: []string{fmt.Sprintf("arn:%s:iam::*:*", s.Partition)},
		},
		{
			Sid: "DenyInstanceProfileWriteOutsideAutoMode", Effect: deny, Action: eksAutoNodeInstanceProfileActions,
			NotResource: []string{fmt.Sprintf("arn:%s:iam::*:instance-profile/eks*", s.Partition)},
			Arrays:      policy.ArrayNotResource,
		},
		{
			Sid: "DenyPassRoleExceptNodeRoles", Effect: deny, Action: []string{"iam:PassRole"},
			NotResource: nodeRoles, Arrays: policy.ArrayNotResource,
		},
		{
			Sid: "DenyPassRoleExceptToEC2", Effect: deny, Action: []string{"iam:PassRole"}, Resource: star(),
			Condition: []policy.Condition{cond("StringNotEquals", "iam:PassedToService", "ec2.amazonaws.com", "ec2.amazonaws.com.cn")},
		},
		{
			Sid: "DenyServiceLinkedRoleExceptAutoMode", Effect: deny, Action: []string{"iam:CreateServiceLinkedRole"}, Resource: star(),
			Condition: []policy.Condition{cond("StringNotEquals", "iam:AWSServiceName", eksAutoNodeServiceLinkedRoles...)},
		},
		{Sid: "DenyAccountLevelIAMWrite", Effect: deny, Action: accountLevelIAMWrites, Resource: star()},
	})
}

// eksAutoNodeServiceLinkedRoles are the services whose service-linked role
// the cluster role's AWS policies let it create: EC2 Spot
// (AmazonEKSComputePolicy) and Elastic Load Balancing (AmazonEKSClusterPolicy,
// AmazonEKSLoadBalancingPolicy).
var eksAutoNodeServiceLinkedRoles = []string{"spot.amazonaws.com", "elasticloadbalancing.amazonaws.com"}

// accountLevelIAMWrites are the IAM writes that have no resource type: IAM
// evaluates them against the resource "*", so a statement scoped to IAM ARNs
// (such as "arn:<partition>:iam::*:*") does not reach them. A boundary that
// denies IAM writes by ARN names them on "*" as well.
var accountLevelIAMWrites = []string{
	"iam:CreateAccountAlias", "iam:DeleteAccountAlias",
	"iam:UpdateAccountPasswordPolicy", "iam:DeleteAccountPasswordPolicy",
	"iam:SetSecurityTokenServicePreferences", "iam:GenerateCredentialReport",
	"iam:EnableOrganizationsRootCredentialsManagement", "iam:DisableOrganizationsRootCredentialsManagement",
	"iam:EnableOrganizationsRootSessions", "iam:DisableOrganizationsRootSessions",
	"iam:EnableOutboundWebIdentityFederation", "iam:DisableOutboundWebIdentityFederation",
}

func (s *Spec) deploy() (string, error) {
	stmts := []policy.Statement{
		allowAll(),
		{
			Sid: "DenyCreateRoleWithoutProjectTag", Effect: deny, Action: []string{actionCreateRole}, Resource: star(),
			Condition: []policy.Condition{cond("Null", "aws:RequestTag/project", "true")},
		},
		{
			Sid: "DenyCreateRoleWithoutClusterTag", Effect: deny, Action: []string{actionCreateRole}, Resource: star(),
			Condition: []policy.Condition{cond("Null", "aws:RequestTag/cluster", "true")},
		},
		denyWithoutBoundary("DenyCreateOrChangeWithoutAllowedBoundary", s.DelegateARNs(s.Names.Deploy)),
		s.denyBoundaryEdit(),
		noBoundaryDelete(),
	}

	return marshal(s.Names.Deploy, append(stmts, s.denyProtected()...))
}

// project restricts every resource access to the principal's own project, by
// the ${aws:PrincipalTag/project} variable, and denies IAM entirely.
func (s *Spec) project() (string, error) {
	const tag = "${aws:PrincipalTag/project}"

	byProject := []policy.Condition{cond(condStringEquals, "aws:ResourceTag/project", tag)}

	return marshal(s.Names.Project, []policy.Statement{
		{
			Sid: "AllowSSMByProject", Effect: allow, Action: []string{"ssm:*"},
			Resource: []string{fmt.Sprintf("arn:%s:ssm:*:*:parameter/%s/*", s.Partition, tag)},
		},
		{Sid: "AllowSMByProject", Effect: allow, Action: []string{"secretsmanager:*"}, Resource: star(), Condition: byProject},
		{Sid: "AllowKMSByProject", Effect: allow, Action: []string{"kms:*"}, Resource: star(), Condition: byProject},
		{
			Sid: "AllowS3ByProject", Effect: allow, Action: []string{"s3:*"},
			Resource: []string{
				fmt.Sprintf("arn:%s:s3:::%s-*", s.Partition, tag),
				fmt.Sprintf("arn:%s:s3:::%s-*/*", s.Partition, tag),
			},
		},
		{Sid: "DenyAllIAM", Effect: deny, Action: []string{"iam:*"}, Resource: star()},
	})
}

func (s *Spec) audit() (string, error) { return s.auditAs(s.Names.Audit) }

// roleAuditor is the audit boundary under the role name: the same document.
func (s *Spec) roleAuditor() (string, error) { return s.auditAs(s.Names.RoleAuditor) }

func (s *Spec) auditAs(name string) (string, error) {
	return marshal(name, []policy.Statement{
		allowAll(),
		denyAllIAMWrite(),
		{Sid: "DenyDestructiveActions", Effect: deny, Action: destructiveActions, Resource: star()},
		{
			Sid: "DenyDeletePulumiStateBuckets", Effect: deny, Action: []string{"s3:DeleteBucket"},
			Resource: []string{fmt.Sprintf("arn:%s:s3:::pulumi-state-*", s.Partition)},
		},
	})
}

// Policies returns the boundary policies every account carries, each as a
// registry.Boundary, in a stable order: the legacy shapes (admin, viewer,
// default, ACK IAM, CAPA, EKS Auto Mode node, deploy, project, audit), then the
// role/controller/project shapes (role admin, role deployer, role auditor, the
// five ACK controllers, the project builder, the employee builder, the project
// workload), then Grun, then the edge installation, its deployer and the edge
// keys, then the Extra boundaries in the order given. A generation whose names are all empty is left out, except
// Default and EKSAutoNode, which are always rendered. The viewer is deprecated (use the
// default) and kept for existing roles; it is the default's document.
func Policies(s Spec) ([]registry.Boundary, error) {
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("boundary: %w", err)
	}

	type shape struct {
		name  string
		build func() (string, error)
	}

	var (
		out  []registry.Boundary
		errs []error
	)

	for _, sh := range []shape{
		{s.Names.Admin, s.admin},
		{s.Names.Viewer, s.viewer},
		{s.Names.Default, s.viewer},
		{s.Names.ACKIAM, s.ackIAM},
		{s.Names.CAPA, s.capa},
		{s.Names.EKSAutoNode, s.eksAutoNode},
		{s.Names.Deploy, s.deploy},
		{s.Names.Project, s.project},
		{s.Names.Audit, s.audit},
		{s.Names.RoleAdmin, s.roleAdmin},
		{s.Names.RoleDeployer, s.roleDeployer},
		{s.Names.RoleAuditor, s.roleAuditor},
		{s.Names.ACKControllerIAM, s.controllerIAM},
		{s.Names.ACKControllerEKS, s.controllerEKS},
		{s.Names.ACKControllerS3, s.controllerS3},
		{s.Names.ACKControllerKMS, s.controllerKMS},
		{s.Names.ACKControllerDynamoDB, s.controllerDynamoDB},
		{s.Names.ProjectACK, s.projectACK},
		{s.Names.EmployeeACK, s.employeeACK},
		{s.Names.ProjectWorkload, s.projectWorkload},
		{s.Names.Grun, s.grun},
		{s.Names.EdgeInstallation, s.edgeInstallation},
		{s.Names.EdgeInstallationDeployer, s.edgeInstallationDeployer},
		{s.Names.EdgeKeys, s.edgeKeys},
	} {
		if sh.name == "" {
			continue
		}

		doc, err := sh.build()
		if err != nil {
			errs = append(errs, err)

			continue
		}

		out = append(out, registry.Boundary{Name: sh.name, Document: doc})
	}

	extra, extraErrs := s.extraPolicies()
	errs = append(errs, extraErrs...)
	out = append(out, extra...)

	// The documents are fixed by what was rendered: the check is of the final
	// size, guards included, and of every document, because a delegator grows
	// by one entry for each boundary it delegates.
	errs = append(errs, checkSizes(out)...)

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	return out, nil
}

// denyPermissionSetRoleResources returns the roles DenyChangePermissionsSetsRoles
// protects: the roles Identity Center reserves for permission sets and the
// service-linked roles. In the management account Identity Center writes a
// permission set's policies and boundary onto its reserved roles with the
// permissions of the caller, so the management variant of the admin boundary
// leaves the reserved roles out and keeps the service-linked roles (the
// provisioning path does not change them). Member accounts are provisioned
// through the service-linked role, so every other variant lists both.
func (s *Spec) denyPermissionSetRoleResources() []string {
	serviceLinked := fmt.Sprintf("arn:%s:iam::*:role/AWSServiceRoleFor*", s.Partition)
	if s.OrgAdmin == OrgAdminManagement {
		return []string{serviceLinked}
	}

	return []string{fmt.Sprintf("arn:%s:iam::*:role/aws-reserved/sso.amazonaws.com/*", s.Partition), serviceLinked}
}
