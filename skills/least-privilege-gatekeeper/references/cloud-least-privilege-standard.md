# Cloud Least Privilege and Permissions Standard

Version 1.0 · 2026-12-14 · Applies to AWS, GCP, Azure/Entra ID, Kubernetes, and CI/CD identities

Assumptions this standard makes:
- The wildcard ban covers every statement that grants or widens access: allow statements, trust policies, sharing, and memberships. Guardrails that only restrict (deny statements, SCPs, RCPs, Azure Policy deny, GCP deny policies) are exempt, because a deny can't list every resource ahead of time.
- A small number of AWS APIs cannot be expressed without a wildcard. Section 4.3 lists them as a closed set of structural exceptions. The alternative for each is to not grant that access at all.

---

## 1. Purpose and scope

This standard sets mandatory controls for every identity that can call a cloud control plane or data plane:
- Human users, including break-glass accounts
- Workload identities
- CI/CD identities
- Third-party and vendor identities
- Kubernetes service accounts that are bridged to cloud IAM

It covers four things: how permissions are granted, which permissions are banned outright, which permissions are restricted to named security roles, and how tenants are kept isolated.

Normative terms: MUST, MUST NOT, SHOULD follow RFC 2119.

## 2. Definitions

| Term | Meaning |
|---|---|
| Principal | Any identity that authenticates: user, group, role, service account, managed identity, service principal, K8s service account |
| Grant | Any policy element that allows access: allow statement, role binding, role assignment, trust policy, resource policy, ACL, share |
| Guardrail | A policy that can only restrict: SCP, RCP, permissions boundary, GCP deny policy or Principal Access Boundary, Azure Policy deny, deny assignment |
| Escalation primitive | A permission, or a set of permissions, that lets a principal gain permissions it was not granted |
| Side channel | A permission that creates a path for access, execution, or data movement outside the monitored and approved paths |
| Obfuscation permission | A permission that reduces visibility: it stops, filters, redirects, or deletes logs, findings, or detections |
| Blast-radius unit | AWS account, GCP project, Azure subscription |
| Structural exception | A wildcard the platform requires and that cannot be removed. Listed in 4.3 |

## 3. Core least-privilege rules

| ID | Rule |
|---|---|
| LP-01 | Every grant MUST name exact actions, exact resources, and the conditions under which it applies. |
| LP-02 | Every grant MUST be traceable to an owner, a workload or job function, and a ticket or IaC commit. |
| LP-03 | Grants MUST be defined in IaC and deployed by pipeline. Console or CLI grants to production are prohibited, except break-glass. |
| LP-04 | One workload gets one identity. Identities MUST NOT be shared across workloads, environments, or tenants. |
| LP-05 | Production and non-production MUST be in separate blast-radius units, with separate deploy identities. |
| LP-06 | Read and write MUST be separate grants. Read-only roles MUST NOT include secret reads, key reads, data-plane object reads, or credential-listing actions unless the job requires them. |
| LP-07 | Control-plane and data-plane access MUST be granted separately. A control-plane role MUST NOT give implicit data access (see CP-01 in Section 13). |
| LP-08 | Provider-managed or built-in policies and roles MUST NOT be attached in production. Copy the required actions into a customer-managed definition and trim them. |
| LP-09 | Inline policies are prohibited. Use customer-managed policies or custom roles so they can be found, versioned, and reviewed. |
| LP-10 | `NotAction`, `NotResource`, `NotPrincipal`, and Azure `NotActions` / `NotDataActions` MUST NOT appear in grants. |
| LP-11 | Allow conditions MUST fail closed (Section 12). |
| LP-12 | Human privileged access MUST be just-in-time and time-bound. Standing admin is prohibited. |
| LP-13 | Long-lived credentials are prohibited where a federated or short-lived option exists (Section 5). |
| LP-14 | Escalation primitives (Section 7) and side-channel or obfuscation permissions (Section 8) MUST be blocked by guardrail for every principal outside a named allowlist of security and platform roles. |
| LP-15 | Unused permissions and identities MUST be removed on the schedule in Section 14. |

Why LP-08 exists:
- AWS's own guidance says its managed policies may not be least privilege for a given use case, because they are written for every customer.
- The OWASP Secure Cloud Architecture cheat sheet flags broad built-in roles such as `*FullAccess`, `Contributor`, and GCP `Owner`/`Editor`, because they bundle routine access with deletion, key administration, and secret reads.

## 4. Wildcard prohibition

### 4.1 Rules

| ID | Rule |
|---|---|
| WC-01 | No `*` or `?` in any action, permission, or Azure action string. This covers full wildcards (`*`), service wildcards (`s3:*`, `Microsoft.Storage/*`), and partial wildcards (`s3:Get*`, `*/read`). |
| WC-02 | No `*` in any resource or ARN segment: service, region, account, resource type, or resource ID. |
| WC-03 | No `"Principal": "*"` and no `"Principal": {"AWS": "*"}`. |
| WC-04 | No account-root principals (`arn:aws:iam::<acct>:root`) in trust or resource policies. Trusting root hands the decision to every admin in that account. Name the exact role ARN. |
| WC-05 | No `allUsers` or `allAuthenticatedUsers` in GCP bindings. Both are functional wildcards. |
| WC-06 | No `StringLike`, `ArnLike`, or `ForAnyValue:StringLike` in allow conditions. Use `StringEquals`, `ArnEquals`, or `ForAllValues:StringEquals` with a Null guard. |
| WC-07 | No GCP IAM Condition prefix or pattern functions in grants: `startsWith`, `endsWith`, `matches`, `extract`. Use `==` on the full resource name. |
| WC-08 | No OIDC or federation subject wildcards. Examples: `repo:org/*`, `system:serviceaccount:ns:*`, Azure federated credential subjects with patterns. |
| WC-09 | No Kubernetes RBAC `"*"` in `verbs`, `resources`, `apiGroups`, or `nonResourceURLs`. |
| WC-10 | Azure custom role `AssignableScopes` MUST NOT be `/` (tenant root). Use the exact resource group or management group. |
| WC-11 | Built-in roles and managed policies that contain wildcards are prohibited, whatever their name (see 6.1). |
| WC-12 | Exact ARNs MUST be generated from the IaC resource inventory, not typed by hand. This is the compliant way to scope deploy roles that create resources. |

### 4.2 Where the ban collides with platform mechanics

| Collision | Platform | Compliant pattern |
|---|---|---|
| Deploy role creates IAM roles, buckets, queues | AWS | Generate the deploy policy from the IaC plan so every ARN is exact. Use `iam:PermissionsBoundary` with `StringEquals` on `iam:CreateRole`. |
| Built-in Reader (`*/read`), Contributor (`*`), Owner (`*`) | Azure | Custom roles with explicit action lists. The ban can be met fully in Azure. |
| Basic roles (viewer, editor, owner) | GCP | Custom roles with an explicit `includedPermissions` list, bound at the resource. The ban can be met fully in GCP. |
| Project-level `roles/iam.serviceAccountUser` | GCP | Bind it on the single service account resource. |
| S3 object actions on dynamic keys | AWS | No wildcard-free pattern exists. Structural exception SX-1. |
| CloudWatch Logs streams | AWS | Log stream ARNs need a suffix. Structural exception SX-2. |
| Actions with no resource-level support (many `Describe`/`List`) | AWS | Don't grant them to workloads. Give humans inventory through a central CSPM or AWS Config aggregator. Otherwise structural exception SX-3. |

### 4.3 Structural exceptions (closed list)

Adding anything to this list requires approval from security leadership. Each exception is tagged in IaC and checked by the pipeline.

| ID | Allowed form | Constraints |
|---|---|---|
| SX-1 | `arn:aws:s3:::<exact-bucket>/<exact-prefix>/*` | Suffix only. The bucket and the tenant/app prefix MUST be exact. Actions MUST be listed individually. Not allowed on bucket-level ARNs. |
| SX-2 | `arn:aws:logs:<region>:<acct>:log-group:<exact-name>:*` | Limited to `logs:CreateLogStream` and `logs:PutLogEvents`. |
| SX-3 | `"Resource": "*"` | Only for actions that the AWS Service Authorization Reference lists with no resource types. Each action named individually. Never for write actions in Section 7 or 8. |

## 5. Identity and credential rules

| ID | Rule |
|---|---|
| ID-01 | Humans authenticate through federation only: IAM Identity Center, Cloud Identity / Workforce Identity Federation, Entra ID. No local IAM users with console passwords. |
| ID-02 | Humans with privileged access MUST use phishing-resistant MFA (FIDO2 or platform authenticator). |
| ID-03 | Workloads use platform identities only: IAM roles, GCP service accounts through attached identity or Workload Identity, Azure managed identities. |
| ID-04 | AWS access keys, GCP service account keys, GCP HMAC keys, API keys, and Entra client secrets are prohibited where a federated option exists. Where one is unavoidable: 90-day maximum lifetime, stored in a secrets manager, owner tagged, alerted on use from new IPs or ASNs. |
| ID-05 | CI/CD authenticates through OIDC federation with an exact `sub` claim that names org, repo, and environment or protected ref. Plan and apply MUST be separate identities. Only the apply identity can write, and only from a protected environment. |
| ID-06 | Third-party access MUST use an exact vendor role ARN plus `sts:ExternalId` (AWS), a dedicated service account with no keys (GCP), or a dedicated service principal with certificate credentials and an app instance property lock (Entra). |
| ID-07 | EC2 MUST require IMDSv2 (`ec2:MetadataHttpTokens = required`, enforced by SCP). Pods MUST NOT reach node metadata. Use EKS Pod Identity or IRSA, GKE Workload Identity, or AKS Workload Identity. |
| ID-08 | Break-glass: two accounts per cloud, hardware keys, credentials split across custodians, excluded from automation, high-severity alert on any sign-in, used only under a declared incident. |
| ID-09 | Human role sessions MUST set `sts:SourceIdentity` (AWS) so actions trace back to a person through role chaining. |
| ID-10 | `sts:TagSession` MUST be denied to every principal except the approved token broker when session tags drive ABAC or tenancy. |
| ID-11 | GCP: enforce `iam.disableServiceAccountKeyCreation`, `iam.disableServiceAccountKeyUpload`, `iam.allowedPolicyMemberDomains`, and `iam.automaticIamGrantsForDefaultServiceAccounts`. |
| ID-12 | Entra: set an app instance property lock on every multi-tenant or privileged app registration. App and service principal owners count as privileged (see 7.4). |

GCP notes:
- `iam.disableServiceAccountKeyCreation` blocks creation of external service account keys, which removes a major source of unmanaged long-term credentials.
- `iam.allowedPolicyMemberDomains` (domain restricted sharing) limits IAM policies to managed identities in your own organization's domains.

## 6. Over-permission controls

### 6.1 Prohibited in production

| AWS | GCP | Azure / Entra |
|---|---|---|
| AdministratorAccess | roles/owner | Owner (except at most 3 named owners per subscription, through PIM) |
| PowerUserAccess | roles/editor | Contributor |
| ReadOnlyAccess, ViewOnlyAccess (use custom read) | roles/viewer | Reader (`*/read`) |
| IAMFullAccess | roles/iam.securityAdmin (outside security team) | User Access Administrator |
| Any `*FullAccess` managed policy | roles/resourcemanager.projectIamAdmin (outside platform team) | Role Based Access Control Administrator without an ABAC condition |
| AWSCloudFormationFullAccess on app roles | roles/iam.serviceAccountTokenCreator at project level | Global Administrator for daily work |
| AmazonEC2FullAccess, AmazonS3FullAccess | roles/iam.serviceAccountUser at project level | Application Administrator, Cloud Application Administrator (standing) |
| Any customer policy with `"Action": "*"` | Compute Engine default SA holding Editor | Any custom role with wildcard Actions |

Provider guidance behind these limits:
- Google advises against basic roles in production. They carry thousands of permissions across every Google Cloud service.
- Microsoft recommends no more than 3 subscription owners, to limit breach exposure from a compromised owner.
- Microsoft recommends keeping Global Administrator assignments under five people.

### 6.2 Scope rules

| ID | Rule |
|---|---|
| OP-01 | Grant at the lowest scope the platform supports: resource, then resource group or bucket, then project, account, or subscription. Grants at org, folder, or management group level are for platform and security roles only. |
| OP-02 | Azure: avoid broad roles at broad scopes, even when that seems more convenient at first. |
| OP-03 | Delegated role-assignment rights MUST be constrained. Azure: ABAC conditions on `roleAssignments/write` that limit which roles and principal types can be assigned. AWS: permissions boundaries enforced through a `iam:PermissionsBoundary` condition. GCP: Principal Access Boundary plus deny policies. |
| OP-04 | A grant that includes any permission from Section 7 or 8 needs a security review, even when it is otherwise scoped. |

## 7. Privilege escalation primitives

These permissions MUST be denied by guardrail to every principal except named platform/IAM and security roles. Granting them anywhere else is a policy violation, whatever the scope.

Sources: Rhino Security Labs published 21 AWS escalation methods that go from a compromised low-privilege account to full admin. Datadog's pathfinding.cloud tracks the AWS escalation paths documented since then, and new ones keep appearing.

### 7.1 AWS

| Class | Permissions | Path |
|---|---|---|
| Policy self-edit | `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion` | Rewrite an attached policy. `iam:CreatePolicyVersion` alone can yield full admin of the account. |
| Policy attach / inline | `iam:AttachUserPolicy`, `iam:AttachGroupPolicy`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`, `iam:PutGroupPolicy`, `iam:PutRolePolicy`, `iam:AddUserToGroup` | Grant yourself anything |
| Boundary removal | `iam:DeleteRolePermissionsBoundary`, `iam:DeleteUserPermissionsBoundary`, `iam:PutRolePermissionsBoundary`, `iam:PutUserPermissionsBoundary`, `iam:DetachRolePolicy` and `iam:DeletePolicy` on guardrail policies | Remove or replace the cap |
| Trust edit | `iam:UpdateAssumeRolePolicy` | Make a privileged role assumable |
| Credential minting | `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:CreateServiceSpecificCredential`, `iam:ResetServiceSpecificCredential` | Become another user |
| PassRole into new compute | `iam:PassRole` plus any of: `ec2:RunInstances`, `lambda:CreateFunction` (with invoke, event source mapping, or `AddPermission`), `ecs:RegisterTaskDefinition` + `ecs:RunTask`/`CreateService`, `glue:CreateDevEndpoint`/`CreateJob`, `cloudformation:CreateStack`, `codebuild:CreateProject`, `sagemaker:CreateNotebookInstance`/`CreateTrainingJob`/`CreateProcessingJob`, `states:CreateStateMachine`, `datapipeline:CreatePipeline` | Run code as the passed role. With `iam:PassRole` plus `ec2:RunInstances`, an attacker gets whatever any passable role can do, up to full admin. |
| Hijack existing compute | `lambda:UpdateFunctionCode`, `lambda:UpdateFunctionConfiguration` (layers, env, role), `ec2:ModifyInstanceAttribute` (userData), `ec2:AssociateIamInstanceProfile`, `ec2:ReplaceIamInstanceProfileAssociation`, `ssm:SendCommand`, `ssm:StartSession`, `ec2-instance-connect:SendSSHPublicKey`, `ec2-instance-connect:SendSerialConsoleSSHPublicKey`, `glue:UpdateDevEndpoint`, `codebuild:UpdateProject`, `ecs:UpdateService`, `cloudformation:UpdateStack`, `cloudformation:CreateChangeSet` + `ExecuteChangeSet`, `sagemaker:CreatePresignedNotebookInstanceUrl` | Run code as a role the resource already has |
| Role assumption | `sts:AssumeRole` against roles with broad trust | Lateral movement |
| Identity Center | `sso:CreateAccountAssignment`, `sso:PutInlinePolicyToPermissionSet`, `sso:AttachManagedPolicyToPermissionSet`, `sso:CreatePermissionSet`, `identitystore:CreateGroupMembership` | Grant yourself access to any account |
| Org control | `organizations:UpdatePolicy`, `organizations:DetachPolicy`, `organizations:DeletePolicy`, `organizations:LeaveOrganization` | Remove SCPs or RCPs |

PassRole rule: `iam:PassRole` MUST name exact role ARNs and MUST carry `iam:PassedToService` with `StringEquals`.

### 7.2 GCP

| Class | Permissions | Path |
|---|---|---|
| Allow-policy edit | `resourcemanager.organizations.setIamPolicy`, `resourcemanager.folders.setIamPolicy`, `resourcemanager.projects.setIamPolicy`, `iam.serviceAccounts.setIamPolicy`, and any `*.setIamPolicy` on resources holding privileged identities | Grant yourself anything |
| Role edit | `iam.roles.update`, `iam.roles.create` | Add permissions to a role you hold |
| Token minting | `iam.serviceAccounts.getAccessToken`, `iam.serviceAccounts.signBlob`, `iam.serviceAccounts.signJwt`, `iam.serviceAccounts.getOpenIdToken`, `iam.serviceAccounts.implicitDelegation` | Impersonate a more privileged SA. `getAccessToken` lets the caller request an access token for a named service account. |
| Key minting | `iam.serviceAccountKeys.create`, `storage.hmacKeys.create`, `serviceusage.apiKeys.create` | Long-lived credentials |
| actAs into compute | `iam.serviceAccounts.actAs` plus: `compute.instances.create`, `cloudfunctions.functions.create`/`update`/`sourceCodeSet`, `run.services.create`/`update`, `run.jobs.create`, `cloudbuild.builds.create`, `cloudscheduler.jobs.create`, `composer.environments.create`, `dataflow.jobs.create`, `dataproc.clusters.create`, `deploymentmanager.deployments.create`, `workflows.workflows.create` | Run code as the SA |
| Existing compute hijack | `compute.instances.setMetadata`, `compute.projects.setCommonInstanceMetadata` (SSH keys, startup scripts), `compute.instances.setServiceAccount` | Run code as the instance SA |
| Federation tamper | `iam.workloadIdentityPools.create`, `iam.workloadIdentityPoolProviders.create`/`update` | Trust an attacker IdP |
| Guardrail tamper | `orgpolicy.policy.set`, `iam.denypolicies.update`/`delete` | Remove constraints |
| GKE bridge | `container.clusterRoleBindings.create`, `container.roleBindings.create` | In-cluster admin |

### 7.3 Azure RBAC

| Class | Permissions | Path |
|---|---|---|
| Role assignment | `Microsoft.Authorization/roleAssignments/write` | Assign any role to any principal |
| Role definition | `Microsoft.Authorization/roleDefinitions/write` | Widen a role you already hold |
| Root elevation | `Microsoft.Authorization/elevateAccess/action` | Global Admin gains User Access Administrator at root |
| VM execution | `Microsoft.Compute/virtualMachines/runCommand/action`, `Microsoft.Compute/virtualMachines/runCommands/write`, `Microsoft.Compute/virtualMachines/extensions/write` | Run code as the VM's managed identity |
| Identity attach | `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` + `Microsoft.Compute/virtualMachines/write` | Attach an admin identity to a new or existing VM you control, then run commands as it |
| Federated credential | `Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write` | Let an external IdP mint tokens for the identity |
| Automation | `Microsoft.Automation/automationAccounts/runbooks/write`, `Microsoft.Automation/automationAccounts/jobs/write`, `Microsoft.Resources/deploymentScripts/write`, `Microsoft.Logic/workflows/write` | Run code as the account's identity |
| Secrets via control plane | `Microsoft.Storage/storageAccounts/listKeys/action`, `Microsoft.Web/sites/config/list/action`, `Microsoft.Web/sites/publishxml/action`, `Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action`, `Microsoft.KeyVault/vaults/write` (access-policy model) | Data or admin access without a data-plane role |

### 7.4 Entra ID

| Class | Permissions or roles | Path |
|---|---|---|
| App credential injection | Graph `Application.ReadWrite.All`, `Application.ReadWrite.OwnedBy` (owned apps), app or SP ownership, Application Administrator, Cloud Application Administrator | Add a client secret to a more privileged app registration or service principal, then authenticate as it |
| Role management | `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`, Privileged Role Administrator | Assign Global Admin |
| Tenant trust | `Domain.ReadWrite.All`, Hybrid Identity Administrator | Add a federated domain and forge sign-ins |
| Auth policy | `Policy.ReadWrite.ConditionalAccess`, Conditional Access Administrator, Privileged Authentication Administrator | Weaken MFA or CA, reset admin auth methods |
| Consent | `DelegatedPermissionGrant.ReadWrite.All` | Persistent delegated access |

App credential injection is both persistence and escalation: Application Administrators can add credentials to apps that hold higher privileges than they do.

### 7.5 Kubernetes (EKS, GKE, AKS)

Prohibited outside cluster-platform roles:
- The verbs `escalate`, `bind`, and `impersonate`
- `create` on `pods`, `deployments`, `daemonsets`, `jobs`, `cronjobs` in namespaces that hold privileged service accounts
- `get`/`list`/`watch` on `secrets`
- `create` on `serviceaccounts/token`
- `nodes/proxy`
- `certificatesigningrequests/approval`
- `create`/`update` on `mutatingwebhookconfigurations` and `validatingwebhookconfigurations`
- `cluster-admin`

Cloud bridges are prohibited for the same principals:
- Editing EKS access entries or `aws-auth`
- `roles/container.admin`
- AKS cluster admin credential listing

Pods MUST NOT reach node IMDS.

## 8. Side-channel, persistence, exfiltration, and obfuscation permissions

These create unmonitored access paths or reduce visibility after a breach. They MUST be denied by guardrail to every principal except named security or platform roles. Each permission MUST have a SIEM alert mapped to its API event (DT-01).

| Category | AWS | GCP | Azure / Entra |
|---|---|---|---|
| Audit log tamper | `cloudtrail:StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `PutInsightSelectors`, `DeleteEventDataStore`, `StopEventDataStoreIngestion`; `logs:DeleteLogGroup`, `PutRetentionPolicy`, `DeleteSubscriptionFilter`; `s3:PutBucketPolicy`/`PutLifecycleConfiguration`/`DeleteObject` on log buckets | `logging.sinks.delete`/`update`, `logging.exclusions.create`, `logging.buckets.update`/`delete`; `setIamPolicy` changes to `auditConfigs` | `Microsoft.Insights/diagnosticSettings/write`/`delete`, `Microsoft.OperationalInsights/workspaces/delete`, `workspaces/purge/action`, `workspaces/tables/write` (retention); Entra diagnostic settings |
| Detection tamper | `guardduty:DeleteDetector`, `UpdateDetector`, `CreateFilter` (auto-archive), `CreateIPSet`/`UpdateIPSet` (trusted IPs), `DisassociateFromAdministratorAccount`; `securityhub:DisableSecurityHub`, `BatchUpdateFindings`; `config:StopConfigurationRecorder`, `DeleteConfigurationRecorder`, `DeleteDeliveryChannel`; `access-analyzer:DeleteAnalyzer`, `CreateArchiveRule`; `inspector2:Disable`; `macie2:DisableMacie` | `securitycenter.muteconfigs.create`, `securitycenter.findings.setMute`, `securitycenter.notificationconfig.delete`/`update` | `Microsoft.Security/pricings/write` (Defender downgrade), `Microsoft.Security/alertsSuppressionRules/write`, `Microsoft.Security/securityContacts/delete`, `Microsoft.SecurityInsights/alertRules/delete`, `Microsoft.SecurityInsights/automationRules/write` |
| Guardrail tamper | `organizations:DetachPolicy`, `UpdatePolicy`, `DeletePolicy`, `LeaveOrganization`; boundary deletion | `orgpolicy.policy.set`, `iam.denypolicies.update`/`delete`, `accesscontextmanager.servicePerimeters.update` | `Microsoft.Authorization/policyAssignments/delete`, `policyExemptions/write`, `locks/delete`, `Microsoft.Management/managementGroups/subscriptions/write` (move subscription out) |
| Shadow identities | `iam:CreateUser`, `CreateRole`, `CreateSAMLProvider`, `UpdateSAMLProvider`, `CreateOpenIDConnectProvider`, `AddClientIDToOpenIDConnectProvider`, `UpdateOpenIDConnectProviderThumbprint`; `sts:GetFederationToken` (session survives user deletion) | `iam.serviceAccounts.create`, `iam.workloadIdentityPools.create`, `iam.workloadIdentityPoolProviders.create`, workforce pool creation | `Microsoft.ManagedIdentity/userAssignedIdentities/write`, `federatedIdentityCredentials/write`; Entra app registration, B2B invites, federated domains |
| Credential side doors | `iam:CreateAccessKey`, `CreateLoginProfile`, `CreateServiceSpecificCredential`; `ssm:StartSession`; EC2 Instance Connect | `iam.serviceAccountKeys.create`/`upload`, `storage.hmacKeys.create`, `serviceusage.apiKeys.create`, `compute.instances.setMetadata` (ssh-keys) | `listKeys` on Storage, Cosmos DB, Event Hubs, Service Bus; `listAccountSas/action`, `listServiceSas/action`; Web publishing credentials; AKS admin credential |
| External sharing and exfil | `s3:PutBucketPolicy`, `PutBucketAcl`, `PutReplicationConfiguration`, `PutAccessPointPolicy`, `PutBucketPublicAccessBlock`, `PutAccountPublicAccessBlock`; `ec2:ModifySnapshotAttribute`, `ModifyImageAttribute`; `rds:ModifyDBSnapshotAttribute`, `ModifyDBClusterSnapshotAttribute`; `ram:CreateResourceShare`, `AssociateResourceShare`; `kms:CreateGrant`, `PutKeyPolicy`; `lambda:AddPermission`, `CreateFunctionUrlConfig` (AuthType NONE); `sqs:SetQueueAttributes`, `sns:SetTopicAttributes`, `ecr:SetRepositoryPolicy`, `secretsmanager:PutResourcePolicy`, `backup:PutBackupVaultAccessPolicy`; `logs:PutSubscriptionFilter` to external destinations | `storage.buckets.setIamPolicy`, `compute.snapshots.setIamPolicy`, `compute.images.setIamPolicy`, `bigquery.datasets.setIamPolicy`/`update`, `storagetransfer.jobs.create`, `pubsub.topics.attachSubscription`, sinks to external projects | `Microsoft.Compute/snapshots/beginGetAccess/action`, `Microsoft.Compute/disks/beginGetAccess/action` (SAS export), storage account writes that turn on public blob access or open network rules, object replication policies, gallery sharing, Event Grid subscriptions to external endpoints |
| Covert execution and scheduling | `events:PutRule`, `PutTargets`; `scheduler:CreateSchedule`; `lambda:PublishLayerVersion`, `CreateFunction`; `ssm:CreateAssociation`, `CreateDocument`; `cloudformation:CreateStackSet`; `iot:CreateTopicRule` | `cloudscheduler.jobs.create`, `cloudfunctions.functions.create`, `run.services.create`, `eventarc.triggers.create`, `cloudbuild.builds.create`, push subscriptions | Automation runbooks, Logic Apps, Function Apps, VM extensions (CustomScriptExtension), `deploymentScripts/write` |
| Network side channels | `ec2:CreateVpcPeeringConnection`, `AcceptVpcPeeringConnection`, `CreateTransitGatewayVpcAttachment`, `CreateVpcEndpoint`, `AuthorizeSecurityGroupIngress`/`Egress`, `CreateInternetGateway`, `AttachInternetGateway`, `CreateNatGateway`, `CreateRoute`, `CreateTrafficMirrorSession`, `DeleteFlowLogs`; `route53:ChangeResourceRecordSets`; `route53resolver:DisassociateResolverQueryLogConfig` | `compute.networks.addPeering`, `compute.firewalls.create`/`update`, `compute.routes.create`, `compute.packetMirrorings.create`, `dns.changes.create` | `virtualNetworkPeerings/write`, `networkSecurityGroups/securityRules/write`, `routeTables/routes/write`, `privateEndpoints/write`, `networkWatchers/packetCaptures/write`, `networkWatchers/flowLogs/delete`, DNS zone writes |
| Key abuse (lockout, ransomware, re-encryption) | `kms:ScheduleKeyDeletion`, `DisableKey`, `PutKeyPolicy`, `ImportKeyMaterial`, `CreateCustomKeyStore`; `s3:PutEncryptionConfiguration` pointing at a foreign key | `cloudkms.cryptoKeyVersions.destroy`/`disable`, `cloudkms.cryptoKeys.setIamPolicy`, EKM connection changes | Key Vault key delete, `Microsoft.KeyVault/locations/deletedVaults/purge/action`, turning off purge protection |
| Backup destruction | `backup:DeleteRecoveryPoint`, `DeleteBackupVault`, `DeleteBackupVaultLockConfiguration`; `s3:PutBucketVersioning` (suspend); `rds:DeleteDBSnapshot`; `ec2:DeleteSnapshot` | `compute.snapshots.delete`, `storage.buckets.update` (retention or versioning off), Backup and DR vault deletes | `Microsoft.RecoveryServices/vaults/backupconfig/write` (soft delete off), immutability policy changes |
| Sprawl and hiding | `account:EnableRegion`, `organizations:CreateAccount`, `InviteAccountToOrganization` | `resourcemanager.projects.create`, `billing.resourceAssociations.create` | `Microsoft.Subscription/aliases/write`, new tenants |
| ABAC tag tampering | `iam:TagRole`, `UntagRole`, `TagUser`, `ec2:CreateTags`/`DeleteTags` on ABAC-governed keys | `resourcemanager.tagValueBindings.create`/`delete` | `Microsoft.Resources/tags/write`, Entra custom security attributes |

Required guardrail baseline for this section:
- AWS: SCP deny on every audit, detection, guardrail, key-destruction, backup-destruction, and sharing action above for all principals except named security and platform role ARNs. Also deny every action in non-approved regions. `StopLogging`, `DeleteTrail`, and `UpdateTrail` combined with `PutEventSelectors` are the most damaging CloudTrail operations: they suspend, remove, or quietly filter logging. Deny `organizations:LeaveOrganization` org-wide.
- GCP: org-level deny policy on the sink, exclusion, mute, key-minting, and `setIamPolicy` permissions for every principal except named security groups. Log buckets locked with retention policies. A modified sink can redirect logs to an attacker-controlled destination.
- Azure: Azure Policy deny on diagnostic-setting removal, public network access, and Defender plan downgrades. Resource locks on log workspaces and backup vaults. PIM for every role holding these actions.

## 9. Tenant isolation

### 9.1 Control-plane isolation (cloud IAM)

| ID | Rule |
|---|---|
| TI-01 | Choose a tenancy model per data class and document it: siloed (account, project, or subscription per tenant), bridged (shared compute, per-tenant data stores), or pooled (shared everything with ABAC). The account, subscription, or project is the primary blast-radius boundary. VPCs isolate traffic, not the control plane. |
| TI-02 | Siloed tenants MUST NOT share IAM roles, service accounts, managed identities, KMS keys, or CI/CD deploy identities. |
| TI-03 | Pooled tenants MUST use a token broker. The broker assumes a tenant-scoped role with session tags (`tenant_id`) and an inline session policy. The broker role is a Tier 0 asset: exact trust, no human access, alert on any use outside the broker workload. |
| TI-04 | Tenant scoping in policy MUST use exact equality: `dynamodb:LeadingKeys` with `ForAllValues:StringEquals` on `${aws:PrincipalTag/tenant_id}` plus a Null guard; `kms:EncryptionContext:tenant_id` equality; GCP `resource.name ==`; Azure ABAC equality on container name or blob index tag. |
| TI-05 | Where data needs cryptographic isolation, use per-tenant KMS keys with key policies that name only that tenant's roles. |
| TI-06 | S3 tenant isolation is either one bucket per tenant, or a shared bucket under structural exception SX-1 with an exact tenant prefix. Shared-bucket designs MUST add a bucket policy that denies any principal whose `tenant_id` tag does not match. |
| TI-07 | Principals MUST NOT be able to set or change their own tenant tags (ID-10, Section 8 ABAC row). |
| TI-08 | Platform identities that operate across tenants (migrations, billing, support) MUST be separate from tenant-scoped identities, separately authorized, and JIT for humans. |
| TI-09 | Logs, queues, caches, and search indexes are not isolation boundaries unless the tenant is enforced at write and read. |
| TI-10 | Every release MUST pass automated cross-tenant negative tests: tenant A's credentials against tenant B's resources at the API, IAM, and data layers. A pass is a deny. |

### 9.2 Application data-plane isolation (OWASP Multi-Tenant)

- Establish tenant context early in the request, bound to a server-verified identity and current membership. Client-supplied tenant IDs are selectors only. Fail closed when verified context is missing.
- ORM filtering is defense in depth only. It misses raw SQL, Core statements, and flush writes, so database policies stay the final boundary.
- Request roles MUST NOT be superusers or hold `BYPASSRLS`. Privileged connections are kept for migrations and audited admin jobs.
- API credentials MUST be bound to explicit tenant sets, environments, and permission scopes. Cross-tenant service identities need their own authorization.
- For async work, derive tenant context from the authenticated producer, not message fields, and re-check authorization when the message is consumed.
- Audit stores MUST be append-only and tamper-evident. Tenant admins MUST NOT get platform-wide audit access.
- Don'ts: skipping authorization for internal services, giving one tenant's credential access to others, treating a shared queue or topic as an isolation boundary.

## 10. Cross-account trust, federation, and confused deputy

| ID | Rule |
|---|---|
| XT-01 | Trust policies name exact principal ARNs. No account root, no wildcards. |
| XT-02 | Vendor roles require `sts:ExternalId` (`StringEquals`), and the vendor supplies a value unique to your account. The external ID exists to prevent the confused deputy problem, where an entity without permission coerces a more-privileged one into acting for it. |
| XT-03 | Resource policies that trust an AWS service principal MUST include `aws:SourceArn` or `aws:SourceAccount` (`StringEquals`/`ArnEquals`). |
| XT-04 | Resource policies MUST limit principals to the org with `aws:PrincipalOrgID`. Identity policies MUST limit target resources with `aws:ResourceOrgID`. |
| XT-05 | Enable RCPs and apply an org-wide RCP that limits access to org principals for S3, KMS, STS, SQS, and Secrets Manager. RCPs cap permissions on resources across the organization and restrict external access at scale. |
| XT-06 | GCP: VPC Service Controls perimeters around data projects. `iam.allowedPolicyMemberDomains` enforced. |
| XT-07 | Azure: private endpoints plus Azure Policy denying public network access on data services. Cross-tenant access settings default to block. |
| XT-08 | OIDC trust `sub` MUST be exact (`repo:<org>/<repo>:environment:<env>`). `aud` MUST be exact. Pull request and fork refs MUST NOT map to write roles. |
| XT-09 | Role chaining depth for humans MUST NOT exceed 2. Each chain MUST carry SourceIdentity. |

## 11. Organization guardrails (mandatory baseline)

Org-level guardrails (AWS SCPs, Azure management groups with Azure Policy, GCP Organization Policy) MUST be in place so account admins can't switch off baselines like region limits, public-storage blocks, audit-trail protection, or root lockdown.

| Guardrail | AWS | GCP | Azure |
|---|---|---|---|
| Deny Section 7 primitives except platform roles | SCP | IAM deny policy at org | ABAC-conditioned role assignment, PIM, custom roles without these actions |
| Deny Section 8 permissions except security roles | SCP | IAM deny policy at org | Azure Policy deny, resource locks, PIM |
| Region restriction | SCP on `aws:RequestedRegion` | `gcp.resourceLocations` | `allowedLocations` policy |
| Public storage block | Account-level S3 Block Public Access + SCP denying changes | `storage.publicAccessPrevention` | Policy deny on `allowBlobPublicAccess` |
| Root / super-admin lockdown | Centralized root access management, SCP deny on root | Super-admin outside daily use, no SA keys | Global Admin through PIM only, `elevateAccess` alerted |
| IMDSv2 / metadata | SCP requiring `ec2:MetadataHttpTokens` | Workload Identity on GKE | Workload Identity on AKS |
| Long-lived credentials | SCP deny on `iam:CreateUser`, `iam:CreateAccessKey` except named roles | Key creation and upload constraints | Policy requiring certificates over secrets, app instance lock |
| Data perimeter | RCP + VPC endpoint policies | VPC Service Controls | Private endpoints, network security perimeter |
| Leave org / move out | SCP deny on `organizations:LeaveOrganization` | Org policy + deny on project move | Deny on management group subscription moves |

Additional baseline requirements:
- Explicit deny guardrails (AWS explicit `Deny`, Azure Policy `denyAction`, GCP IAM deny policies) on deleting data stores, backups, audit logs, or keys, and on editing IAM.
- Override default internal-allow network rules: the AWS default security group, Azure `AllowVNetInBound`, and GCP `default-allow-internal`.

## 12. Condition rules (fail closed)

| ID | Rule |
|---|---|
| CN-01 | `...IfExists` operators MUST NOT be used in allow statements for security conditions. A missing key makes them pass. |
| CN-02 | `ForAllValues:` conditions MUST pair with `"Null": {"<key>": "false"}`. `ForAllValues` evaluates to true when the key is absent. |
| CN-03 | Tag-based conditions MUST use tags that the principal cannot modify (TI-07). |
| CN-04 | Network conditions (`aws:SourceVpce`, `aws:SourceVpc`) MUST be exact IDs. |
| CN-05 | Time-bound human grants on GCP MUST use `request.time < timestamp("<ISO8601>")`. On Azure, PIM eligibility with a maximum activation length. |
| CN-06 | Use explicit allow-lists, never `NotAction`. Confirm every policy condition fails closed when a context key is missing. |
| CN-07 | Equivalent-action paths MUST be covered. A deny on `s3:DeleteObject` is bypassed by `s3:PutLifecycleConfiguration`. A deny on `ec2:TerminateInstances` is weakened by `ec2:ModifyInstanceAttribute`. Every deny guardrail lists its equivalent actions. |

## 13. Control-plane to data-plane leakage

| ID | Rule |
|---|---|
| CP-01 | A role that can call these actions has data access and MUST be classified as a data role: `listKeys`, `listAccountSas`, `beginGetAccess`, `getAccessToken`, `secretsmanager:GetSecretValue`, `ssm:GetParameter` with decryption, `kms:Decrypt`. |
| CP-02 | Azure: storage accounts MUST disable shared key access (`allowSharedKeyAccess = false`), so Contributor-level `listKeys` gives no data access. |
| CP-03 | AWS: CloudTrail data events MUST be on for S3 buckets, Lambda, and DynamoDB tables that hold sensitive or tenant data. They are off by default. |
| CP-04 | GCP: Data Access audit logs MUST be on for every service holding sensitive or tenant data. Only BigQuery has them on by default. |

## 14. Lifecycle

| ID | Rule |
|---|---|
| LC-01 | Access requests name the identity, exact actions, exact resources, conditions, duration, and justification. |
| LC-02 | Human privileged access is JIT. Default session 1 hour, maximum 4 hours, with approval for production writes. AWS: Identity Center with TEAM or an equivalent. GCP: Privileged Access Manager. Azure/Entra: PIM. |
| LC-03 | Unused permissions are removed after 90 days. Sources: IAM Access Analyzer unused access, GCP IAM recommender, Entra access reviews or Defender CIEM. |
| LC-04 | Unused identities are disabled after 45 days and deleted after 90. |
| LC-05 | Quarterly recertification for every grant containing a Section 7 or 8 permission. Semi-annual for everything else. |
| LC-06 | Offboarding revokes sessions, keys, app credentials, and federated credentials within 24 hours. For tenants: block new operations, revoke credentials, then delete data per retention. |
| LC-07 | Policies are regenerated from observed activity (Access Analyzer policy generation, GCP role recommendations) before each recertification. Drift from the generated baseline is a finding. |

## 15. Pipeline enforcement (policy as code)

Every IaC change that touches IAM MUST pass these checks. A failure blocks the merge.

| Check | Fails on |
|---|---|
| PC-01 Wildcard scan | Any `*` or `?` in Action, Resource, Principal, condition values, K8s RBAC, OIDC `sub`, or Azure Actions, outside a tagged SX exception |
| PC-02 Negation scan | `NotAction`, `NotResource`, `NotPrincipal`, `NotActions` in grants |
| PC-03 Prohibited roles | Any role or managed policy in 6.1 |
| PC-04 Escalation primitives | Any Section 7 permission outside the platform allowlist (AWS: Access Analyzer `check-access-not-granted` with the Section 7 list) |
| PC-05 Side channel / obfuscation | Any Section 8 permission outside the security allowlist |
| PC-06 New access | AWS Access Analyzer `check-no-new-access` against the approved baseline. GCP Policy Simulator. Azure what-if. |
| PC-07 Public / cross-account | `check-no-public-access`; any external principal not in the vendor registry |
| PC-08 PassRole / actAs scope | PassRole without exact ARN and `iam:PassedToService`; project-level `serviceAccountUser` or `serviceAccountTokenCreator` |
| PC-09 Trust policy | Root principals, missing ExternalId for vendors, non-exact OIDC `sub`/`aud`, missing `aws:SourceArn` for service principals |
| PC-10 Fail-open conditions | `IfExists` in allows, `ForAllValues` without a Null guard |
| PC-11 Escalation graph | Path analysis from each new or changed principal to admin (PMapper, pathfinding.cloud data, Cloudsplaining, GCP Policy Analyzer). Any new path fails. |
| PC-12 Deployed-state check | Post-deploy scan compares live IAM to IaC. Console drift opens an incident. |

## 16. Detection requirements

| ID | Rule |
|---|---|
| DT-01 | Every Section 7 and Section 8 API event has a SIEM detection that maps to the calling principal, source IP, user agent, and session SourceIdentity. |
| DT-02 | Break-glass sign-in, root sign-in, Global Admin activation, and `elevateAccess` page on-call immediately. |
| DT-03 | Successful use of a Section 8 action by an allowlisted principal outside a change window is treated as an incident until confirmed. |
| DT-04 | Logs ship to a dedicated log archive account, project, or subscription. Workload accounts have no write or delete access to it. Storage is object-locked or retention-locked. |
| DT-05 | Repeated `AccessDenied` from one principal against escalation primitives or other tenants' resources raises an alert. |
| DT-06 | Each cloud's native threat detection (GuardDuty, Security Command Center, Defender for Cloud) is enabled org-wide from a delegated admin account, and workload accounts cannot turn it off. |

## 17. Common problems

| Problem | What goes wrong | Required fix |
|---|---|---|
| `s3:*` or `Microsoft.Storage/*` on app roles | Grants policy writes, ACL changes, deletes, replication | Exact actions (WC-01) |
| `Resource: "*"` on write actions | Any current or future resource in the account | Exact ARNs generated from IaC (WC-12) |
| Admin managed policies "for now" | Never narrowed, and becomes the production baseline | Prohibited (6.1). Generate policy from activity. |
| Trusting account root | Any admin in the trusted account can assume the role | Exact role ARN (WC-04) |
| OIDC `sub` with `repo:org/*` | Any repo, branch, or fork PR can assume deploy roles | Exact `sub` per environment (XT-08) |
| Unscoped `iam:PassRole` | Pass any role into new compute and become admin | Exact ARN + `iam:PassedToService` |
| Project-level `serviceAccountUser` | actAs on every SA in the project | Bind on the specific SA |
| Default compute SA with Editor | Every VM runs as project editor | `automaticIamGrantsForDefaultServiceAccounts` constraint, dedicated SAs |
| Long-lived keys in CI | Leaked keys stay valid until rotated | OIDC federation (ID-05) |
| Permission creep | Grants pile up across reorgs and projects | 90-day unused removal (LC-03) |
| One role shared across tenants or environments | One compromise reaches every tenant | One identity per workload, environment, and tenant (LP-04, TI-02) |
| "Read-only" roles that read data and secrets | ReadOnlyAccess and Reader include object reads, parameter reads, and more | Custom read roles that exclude data and secret reads (LP-06) |
| `NotAction` allows | New actions the provider releases are granted automatically | Prohibited (LP-10) |
| Fail-open conditions | Missing context key makes the allow pass | CN-01, CN-02 |
| Deny guardrail with an equivalent bypass | Lifecycle rule deletes what the deny protects | Equivalent-action coverage (CN-07) |
| Inline policies | Hidden from central review and reuse | Prohibited (LP-09) |
| Unreviewed resource policies | S3, KMS, Lambda, or SQS policies grant cross-account access outside IAM review | RCPs + Access Analyzer external access + PC-07 |
| ABAC where principals can tag themselves | Self-assigned tenant or team tags | Deny tag writes on governed keys (TI-07) |
| Azure owner sprawl | Every lead holds Owner | At most 3 owners through PIM. Contributor is also prohibited (6.1). |
| Global Admin as a daily account | Phished session compromises the whole tenant | PIM, separate admin accounts, phishing-resistant MFA |
| App or SP owners treated as low privilege | An owner adds a secret and authenticates as a privileged app | Owners governed as privileged. App instance property lock. |
| Contributor plus `listKeys` | Data access without any data-plane role | Shared key access off (CP-02) |
| Pods reaching node IMDS | Every pod inherits the node role | Pod-level identity, IMDS hop limit 1, network policy |
| Guardrails only in used regions | Attacker works in an unmonitored region | Region deny SCP, org-wide detection in every region |
| Tenant context cached in workers or pooled connections | Stale tenant applied to the next request | Per-transaction tenant context, tenant ID in cache keys |
| Data access logging off by default | Reads of tenant data leave no record | CP-03, CP-04 |
| Delegated admin accounts for security services | Compromise reaches every account in the org | Treat as Tier 0, JIT access only, alert on any change |
| Break-glass with no alert | Silent standing admin | DT-02 |

## 18. Exceptions

| Field | Requirement |
|---|---|
| ID, owner, approver | Approver is security leadership for Section 7 or 8 permissions, the AppSec or Security Engineering lead otherwise |
| Exact scope | Identity, actions, resources, conditions. Wildcards only as a registered SX entry. |
| Justification | Why the compliant pattern fails |
| Compensating controls | Detection, session limits, approval gates |
| Expiry | 90 days maximum. Renewal requires re-review. |
| Enforcement | Exception tag in IaC. The pipeline allows only tagged, unexpired exceptions. |

## 19. Cross-cloud equivalence map

| Concept | AWS | GCP | Azure / Entra |
|---|---|---|---|
| Blast-radius unit | Account | Project | Subscription |
| Org guardrail | SCP, RCP | Org Policy, IAM deny policies, Principal Access Boundary | Management groups + Azure Policy, deny assignments |
| Human federation | IAM Identity Center | Cloud Identity, Workforce Identity Federation | Entra ID |
| Workload identity | IAM role (instance profile, Lambda exec, IRSA / Pod Identity) | Service account, GKE Workload Identity | Managed identity, AKS Workload Identity |
| External workload federation | OIDC / SAML IAM providers | Workload Identity Federation | Federated identity credentials |
| Permission container | Customer-managed policy | Custom role | Custom role definition |
| Binding | Policy attachment, trust policy | Allow-policy binding at resource | Role assignment at scope |
| Delegation cap | Permissions boundary | Principal Access Boundary, deny policy | ABAC condition on role assignment |
| Impersonation | `sts:AssumeRole`, `iam:PassRole` | `getAccessToken`, `actAs` | Identity `assign/action`, federated credential |
| JIT | Identity Center + TEAM | Privileged Access Manager | PIM |
| Unused access | IAM Access Analyzer | IAM recommender | Access reviews, Defender CIEM |
| Policy validation | Access Analyzer validation and custom checks | Policy Simulator, Policy Analyzer | Azure Policy, what-if |
| Resource perimeter | RCP, VPC endpoint policies, `aws:ResourceOrgID` | VPC Service Controls | Private endpoints, network security perimeter |
| Audit | CloudTrail | Cloud Audit Logs | Activity Log, Entra audit and sign-in logs |

## 20. Compliant reference examples

### AWS workload policy (tenant-scoped, wildcard-free)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OrdersTableTenantScoped",
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"],
      "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/orders-prod",
      "Condition": {
        "ForAllValues:StringEquals": { "dynamodb:LeadingKeys": ["${aws:PrincipalTag/tenant_id}"] },
        "Null": { "dynamodb:LeadingKeys": "false", "aws:PrincipalTag/tenant_id": "false" }
      }
    },
    {
      "Sid": "OrdersQueueSend",
      "Effect": "Allow",
      "Action": ["sqs:SendMessage"],
      "Resource": "arn:aws:sqs:us-east-1:111122223333:orders-prod-events"
    },
    {
      "Sid": "OrdersKeyViaServiceOnly",
      "Effect": "Allow",
      "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "Condition": {
        "StringEquals": { "kms:ViaService": ["dynamodb.us-east-1.amazonaws.com", "sqs.us-east-1.amazonaws.com"] }
      }
    }
  ]
}
```

### AWS scoped PassRole

```json
{
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::111122223333:role/orders-prod-lambda-exec",
  "Condition": { "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" } }
}
```

### AWS CI/CD trust (GitHub OIDC, exact subject)

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:example-org/orders-service:environment:production"
      }
    }
  }]
}
```

### AWS vendor trust (confused deputy safe)

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::444455556666:role/vendor-scanner" },
    "Action": "sts:AssumeRole",
    "Condition": { "StringEquals": { "sts:ExternalId": "c7a1f9e2-vendor-issued-unique-value" } }
  }]
}
```

### GCP custom role and resource-level binding

```yaml
title: Orders Bucket Object Reader
stage: GA
includedPermissions:
- storage.objects.get
- storage.objects.list
```

```bash
gcloud storage buckets add-iam-policy-binding gs://orders-prod-tenant-acme \
  --member="serviceAccount:orders-api@orders-prod.iam.gserviceaccount.com" \
  --role="projects/orders-prod/roles/ordersBucketObjectReader"
```

Time-bound human access condition:

```text
expression: request.time < timestamp("2027-01-15T00:00:00Z")
```

### Azure custom role (explicit actions, exact assignable scope)

```json
{
  "Name": "Orders Blob Reader",
  "IsCustom": true,
  "Description": "Read blobs in the orders containers",
  "Actions": ["Microsoft.Storage/storageAccounts/blobServices/containers/read"],
  "NotActions": [],
  "DataActions": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
  "NotDataActions": [],
  "AssignableScopes": ["/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-orders-prod"]
}
```

Assignment scope (container level):

```text
/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-orders-prod/providers/Microsoft.Storage/storageAccounts/stordersprod/blobServices/default/containers/tenant-acme
```

Delegation of role assignment MUST carry a condition that constrains which roles and principal types can be assigned.

### Kubernetes Role (exact resource names, exact verbs)

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: orders-config-reader
  namespace: orders-prod
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["orders-config"]
  verbs: ["get"]
```

## 21. References

- OWASP Secure Cloud Architecture Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.html
- OWASP Multi Tenant Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html
- OWASP Access Control, Authorization, Workload Identity Federation, Kubernetes Security, CI CD Security, Cloud Secrets Management, Infrastructure as Code Security cheat sheets: https://cheatsheetseries.owasp.org/index.html
- AWS IAM security best practices: https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html
- AWS confused deputy: https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html
- AWS data perimeters: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_data-perimeters.html
- Rhino Security Labs, AWS privilege escalation: https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
- Datadog pathfinding.cloud: https://securitylabs.datadoghq.com/articles/introducing-pathfinding.cloud/
- Rhino Security Labs, GCP privilege escalation: https://rhinosecuritylabs.com/gcp/privilege-escalation-google-cloud-platform-part-1/
- Google Cloud, Use IAM securely: https://cloud.google.com/iam/docs/using-iam-securely
- Microsoft, Azure RBAC best practices: https://learn.microsoft.com/azure/role-based-access-control/best-practices
- Microsoft, Entra RBAC best practices: https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices
- Praetorian, Azure RBAC privilege escalations: https://www.praetorian.com/blog/azure-rbac-privilege-escalations-azure-vm/
- SpecterOps BloodHound AZMGAddSecret: https://bloodhound.specterops.io/resources/edges/az-mg-add-secret
