// Package boundary builds the permissions boundary policy documents of an
// organization: the policies every account carries and every role is bounded
// by, from a small set of shapes.
//
// The shapes (see Names for what each is called by the caller):
//
//   - Admin: everything, except changing SSO and service-linked roles,
//     creating a role or user without one of its delegated boundaries,
//     editing or deleting any boundary, removing a boundary, and a short list
//     of destructive actions and the state buckets.
//   - Deploy: everything, but a created role needs "project" and "cluster"
//     tags and one of its delegated boundaries; boundaries cannot be edited;
//     the protected roles cannot be changed or passed (see below).
//   - Default (and the deprecated Viewer, the same document): everything
//     except IAM writes. For service roles that need no IAM writes.
//   - Audit: the default plus a destructive-action and state-bucket deny.
//   - Project: only resources tagged or named for the principal's own project
//     (SSM, Secrets Manager, KMS, S3); no IAM at all.
//   - ACKIAM: an "IAM role factory": everything, but a role it creates must
//     carry one of its delegated boundaries, and the protected roles cannot be
//     changed or passed.
//   - CAPA and EKSAutoNode: infrastructure provisioners; CAPA may pass roles
//     (not the protected ones) and create service-linked roles. EKSAutoNode is
//     worn by EKS Auto Mode's cluster role and its node role: everything
//     except IAM writes, but the cluster role, which launches the nodes, may
//     pass a node role (Spec.EKSAutoNodeRoles) to EC2 and manage Auto Mode's
//     instance profiles.
//
// The protected roles (Spec.ProtectedRolePatterns) are the roles that carry
// administrator access to an account or are the way back into it: the
// built-ins (BuiltinProtectedRolePatterns), which are the permission-set roles
// of Identity Center, the organization access role, the Control Tower and
// StackSets roles and break-glass roles, and the deployer and broker roles of
// the caller's own pipelines, which it lists in Spec.ProtectedRoles. A
// principal that may write IAM but is not an administrator could otherwise
// rewrite one of them and become one, so the deployer, the legacy ACK IAM
// factory (ACKIAM) and the role deployer deny changing and passing them, and
// CAPA denies passing them (creating one is denied too, since a pattern may
// name a role that does not exist yet). Spec.ProtectedPolicies, when set, adds
// the same for the customer-managed policies such a role may carry. The list is
// by name and path, never by tag. The
// admin boundaries do not carry these denies: their holder is an administrator
// by design, and they keep their own deny of the permission-set roles.
//
// A second generation of shapes, named by the role, controller and project
// fields of Names, replaces them; both may be rendered together while an
// organization moves its roles over:
//
//   - RoleAdmin, RoleDeployer, RoleAuditor: the three human boundaries. The
//     admin and audit documents are the old ones; the admin delegates each
//     boundary by its exact name, never by a wildcard, and the deployer must
//     name its roles "<cluster>-<project>.*" from its own tags.
//   - ACKControllerIAM, -EKS, -S3, -KMS, -DynamoDB: one allowlist per ACK
//     controller, sized to the platform's own resources (Spec.ACK). For a
//     project the controller assumes the project's builder and acts as it.
//   - ProjectACK and EmployeeACK: the boundary of a builder role. One
//     document for every account and project, keyed on the builder's own
//     "project" and "cluster" role tags; it may create only roles named for its
//     project under the one delegated boundary, may not change or remove
//     those two tags, and has no access to data.
//   - ProjectWorkload: the boundary of the roles a builder creates for pods:
//     data actions on the project's own keys, buckets and repositories, and
//     no IAM. The delegation chain ends here.
//
// Grun, named by Names.Grun and optional beside both generations, is the
// boundary of the roles the self-hosted runners stack (cdk-github-runners)
// creates: everything except IAM writes, with two exceptions, passing the
// stack's own roles (Spec.Grun.RolePrefix) to the listed services and creating
// the listed service-linked roles. It cannot create a role or a user.
//
// EdgeInstallation, EdgeInstallationDeployer and EdgeKeys, each optional beside
// both generations, are the boundaries of an edge installation: its role at run
// time (signs with KMS keys and reads and writes one table, all found by one
// installation tag), the role that makes that role, a wrapping key and the
// table, and a vendor's role that makes the per-site signing keys. The last two
// may stamp the installation tag only at creation, only in the shape
// "<vendor>-edge-<customer>", and never change it.
//
// Extra boundaries, passed in Spec.Extra, are declared by a component as a
// typed policy.Document (github.com/truvity/aws-structure/policy): a name, the
// component's statements, who delegates it and what it delegates. The package
// appends the estate's guards (no edit of a boundary policy, no removal of a
// boundary, and no role creation outside its exact delegates, or none at all for a
// leaf), adds the name to its delegators' lists, and refuses a document over
// IAM's 6,144 characters. Names.Grun and Spec.Grun are deprecated in favour of
// an Extra.
//
// Spec.LegacyProjectNames renders the transition form of ProjectACK,
// ProjectWorkload and RoleDeployer, which also accepts the names projects used
// before the "<cluster>-<project>.<name>" rule.
//
// Spec.OrgAdmin (OrgAdminMode) selects, opt-in, a variant of the admin
// boundary for an organization that uses one admin permission set everywhere:
// OrgAdminManagement for the management account, OrgAdminMember for every
// member account. The zero value changes nothing. See OrgAdminMode.
//
// Who may delegate to whom comes from the caller's hierarchy (Entry); the
// package adds only the special cases that the admin boundaries delegate to
// themselves, and that the old admin boundary (Names.Admin) delegates to
// every boundary of a class by wildcard (the "tech" class, named by
// Spec.ClassPrefix). RoleAdmin has no wildcard.
//
// The package never writes a boundary name, an ARN partition, an account, a
// bucket or a platform role of its own: they are inputs of the Spec.
package boundary
