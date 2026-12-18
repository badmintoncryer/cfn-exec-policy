package main

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
)

// MaxPolicySize is IAM's managed policy size limit (whitespace excluded).
const MaxPolicySize = 6144

// RequiredActions returns the actions the execution role needs to create, update
// and delete every resource in the templates, plus warnings for guesses and the types
// guessed. With passCond, iam:PassRole of a type in passedToService becomes a passRole token.
func RequiredActions(tbl *Table, tpls []*Template, passCond bool) (actions, warnings, guessed []string) {
	return requiredActions(tbl, tpls, passCond, nil)
}

// Why says what needs an action: a resource (Type and LogicalID set) or a
// template parameter or dynamic reference, through which source.
type Why struct {
	Source    string `json:"source"`
	Type      string `json:"type,omitempty"`
	LogicalID string `json:"logicalId,omitempty"`
	Template  string `json:"template"` // stack name, or the template file
}

// The sources of an action.
const (
	srcSchema   = "schema handlers"
	srcMeasured = "hand-written (measured)"
	srcGap      = "missing from the schema (measured)"
	srcValidate = "pre-deployment validation"
	srcFallback = "service wildcard (no handlers in the schema)"
	srcCustom   = "custom resource"
	srcNested   = "nested stack"
	srcSSMParam = "SSM parameter type"
	srcDynamic  = "dynamic reference"
)

// Explain returns, per action, what in the templates needs it.
func Explain(tbl *Table, tpls []*Template, passCond bool) map[string][]Why {
	out := map[string][]Why{}
	requiredActions(tbl, tpls, passCond, func(action string, w Why) {
		if !slices.Contains(out[action], w) {
			out[action] = append(out[action], w)
		}
	})
	return out
}

func requiredActions(tbl *Table, tpls []*Template, passCond bool, note func(string, Why)) (actions, warnings, guessed []string) {
	set := map[string]bool{}
	var why Why
	add := func(as ...string) {
		for _, a := range as {
			set[a] = true
			if note != nil {
				note(a, why)
			}
		}
	}
	warned := map[string]bool{}
	warn := func(format string, args ...any) {
		w := fmt.Sprintf(format, args...)
		if !warned[w] {
			warned[w] = true
			warnings = append(warnings, w)
		}
	}
	for _, t := range tpls {
		name := t.StackName
		if name == "" {
			name = t.Path
		}
		for _, id := range sortedKeys(t.Resources) {
			r := t.Resources[id]
			why = Why{Type: r.Type, LogicalID: id, Template: name}
			var as []string
			switch {
			case r.Type == "AWS::CDK::Metadata":
			case strings.HasPrefix(r.Type, "Custom::") || r.Type == "AWS::CloudFormation::CustomResource":
				// CloudFormation invokes the ServiceToken with the execution role (verified on bench, #3).
				as, why.Source = []string{"lambda:InvokeFunction", "sns:Publish"}, srcCustom
			case tbl.Types[r.Type] != nil:
				as, why.Source = tbl.Types[r.Type], srcSchema
			case measured(r.Type):
				as, why.Source = handWritten[r.Type], srcMeasured
			case tbl.Prefixes[namespace(r.Type)] != "":
				p := tbl.Prefixes[namespace(r.Type)]
				as, why.Source = []string{p + ":*", "iam:PassRole"}, srcFallback
				if !contains(guessed, r.Type) {
					guessed = append(guessed, r.Type)
				}
				warn("%s has no handler permissions in the schema; granting %s:* and iam:PassRole", r.Type, p)
			default:
				if !contains(guessed, r.Type) {
					guessed = append(guessed, r.Type)
				}
				warn("%s is unknown; no permissions granted for it", r.Type)
			}
			for _, a := range as {
				switch {
				case a != "iam:PassRole" || !passCond:
					add(a)
				case passedToService[r.Type] != nil:
					for _, svc := range passedToService[r.Type] {
						add(passRole + svc)
					}
				default:
					add(a)
					warn("%s is not in the --pass-role-condition map; iam:PassRole stays unconditioned", r.Type)
				}
			}
			if g := schemaGaps[r.Type]; len(g) > 0 {
				why.Source = srcGap
				add(g...)
			}
			if len(as) > 0 && strings.HasPrefix(r.Type, "AWS::") {
				// Only AWS types count against service quotas; an unknown type gets nothing.
				why.Source = srcValidate
				add(validationReads...)
				add(validationReadsFor[r.Type]...)
				add(validationReadsIn[namespace(r.Type)]...)
			}
			if r.Type == "AWS::CloudFormation::Stack" {
				// The nested template URL, and the change sets CloudFormation drives nested
				// stacks through (not in the schema; found on bench, #1).
				why.Source = srcNested
				add("s3:GetObject", "cloudformation:CreateChangeSet", "cloudformation:DescribeChangeSet",
					"cloudformation:ExecuteChangeSet", "cloudformation:DeleteChangeSet")
			}
		}
		for _, pid := range sortedKeys(t.Parameters) {
			if p := t.Parameters[pid]; strings.HasPrefix(p.Type, "AWS::SSM::Parameter::Value") {
				why = Why{Source: srcSSMParam, Type: p.Type, LogicalID: pid, Template: name}
				add("ssm:GetParameters")
			}
		}
		why = Why{Source: srcDynamic, Template: name}
		raw := string(t.Raw)
		if strings.Contains(raw, "{{resolve:ssm") {
			add("ssm:GetParameters")
		}
		if strings.Contains(raw, "{{resolve:ssm-secure") {
			add("kms:Decrypt")
		}
		if strings.Contains(raw, "{{resolve:secretsmanager") {
			add("secretsmanager:GetSecretValue", "kms:Decrypt")
		}
	}
	sort.Strings(guessed)
	return sortedKeys(set), warnings, guessed
}

// dynamicRefs is the source RequiredActionsBy files the template-level reads under:
// dynamic references and SSM parameter types.
const dynamicRefs = "dynamic references"

// RequiredActionsBy is RequiredActions with the actions kept apart by what needs
// them: the resource type, or dynamicRefs.
func RequiredActionsBy(tbl *Table, tpls []*Template, passCond bool) (by map[string][]string, warnings, guessed []string) {
	sets := map[string]map[string]bool{}
	_, warnings, guessed = requiredActions(tbl, tpls, passCond, func(a string, w Why) {
		src := w.Type
		if w.Source == srcSSMParam || w.Source == srcDynamic {
			src = dynamicRefs
		}
		if sets[src] == nil {
			sets[src] = map[string]bool{}
		}
		sets[src][a] = true
	})
	by = map[string][]string{}
	for k, set := range sets {
		by[k] = sortedKeys(set)
	}
	return by, warnings, guessed
}

// Compact merges Describe*/List* actions per service and drops actions covered
// by a service wildcard, to keep the policy under the size limit.
func Compact(actions []string) []string {
	bySvc := map[string][]string{}
	for _, a := range actions {
		svc, _, _ := strings.Cut(a, ":")
		bySvc[svc] = append(bySvc[svc], a)
	}
	set := map[string]bool{}
	for svc, as := range bySvc {
		if contains(as, svc+":*") {
			set[svc+":*"] = true
			continue
		}
		for _, verb := range []string{"Describe", "List"} {
			n := 0
			for _, a := range as {
				if strings.HasPrefix(a, svc+":"+verb) {
					n++
				}
			}
			if n >= 2 {
				set[svc+":"+verb+"*"] = true
			}
		}
		for _, a := range as {
			if !Covered(a, sortedKeys(set)) {
				set[a] = true
			}
		}
	}
	return sortedKeys(set)
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// Covered reports whether action is matched by any of the granted patterns.
// A passRole token is also covered by whatever covers iam:PassRole itself.
func Covered(action string, granted []string) bool {
	a := strings.ToLower(action)
	plain, _, _ := strings.Cut(a, ">")
	for _, g := range granted {
		g = strings.ToLower(g)
		if ok, _ := path.Match(g, a); ok {
			return true
		}
		if ok, _ := path.Match(g, plain); ok && !strings.Contains(g, ">") {
			return true
		}
	}
	return false
}

// PolicyDocument is an IAM policy document.
type PolicyDocument struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

// handWritten covers types whose schema lists no handler permissions. Rows are the
// calls CloudFormation made (CloudTrail, invokedBy cloudformation.amazonaws.com)
// while creating, updating and deleting the type on bench, plus iam:PassRole where
// the type takes a role ARN (CloudTrail never shows it). An empty row means the
// type needs nothing. Authorization-only checks never show up in CloudTrail either
// (EC2 tag-on-create needs ec2:CreateTags); the verify pass catches those. Dynamic
// references are left out: RequiredActions adds those from the template. Measured
// 2026-10-06 (#5).
var handWritten = map[string][]string{
	"AWS::CloudFormation::WaitConditionHandle": {},
	"AWS::IAM::UserToGroupAddition":            {"iam:AddUserToGroup", "iam:RemoveUserFromGroup"},
	"AWS::CloudFormation::Macro":               {"iam:PassRole"},
	"AWS::DocDB::DBCluster": {"rds:AddTagsToResource", "rds:CreateDBCluster", "rds:DeleteDBCluster",
		"rds:DescribeDBClusters", "rds:ModifyDBCluster", "rds:RemoveTagsFromResource"},
	"AWS::ElasticLoadBalancingV2::ListenerCertificate": {"elasticloadbalancing:AddListenerCertificates", "elasticloadbalancing:RemoveListenerCertificates"},
	"AWS::KinesisAnalyticsV2::ApplicationCloudWatchLoggingOption": {"kinesisanalytics:AddApplicationCloudWatchLoggingOption",
		"kinesisanalytics:DeleteApplicationCloudWatchLoggingOption", "kinesisanalytics:DescribeApplication", "kinesisanalytics:UpdateApplication"},
	"AWS::LakeFormation::DataLakeSettings": {"lakeformation:GetDataLakeSettings", "lakeformation:PutDataLakeSettings"},
	// Lake Formation checks the Glue resource with the caller's credentials (not in CloudTrail).
	// glue:GetTable is for TableResource grants, which bench did not exercise.
	"AWS::LakeFormation::Permissions": {"glue:GetDatabase", "glue:GetTable", "lakeformation:GrantPermissions", "lakeformation:RevokePermissions"},
	"AWS::MediaLive::Channel": {"iam:PassRole", "medialive:CreateChannel", "medialive:CreateTags", "medialive:DeleteChannel",
		"medialive:DeleteTags", "medialive:DescribeChannel", "medialive:UpdateChannel"},
	"AWS::CloudFormation::WaitCondition": {},
	"AWS::Route53::RecordSetGroup":       {"route53:ChangeResourceRecordSets", "route53:GetChange", "route53:GetHostedZone"},
	// Hourly-billed types (#9), measured 2026-10-08. Tag actions not exercised on bench
	// come from the IAM docs.
	"AWS::DocDB::DBInstance": {"rds:AddTagsToResource", "rds:CreateDBInstance", "rds:DeleteDBInstance",
		"rds:DescribeDBInstances", "rds:ListTagsForResource", "rds:ModifyDBInstance", "rds:RemoveTagsFromResource"},
	"AWS::Elasticsearch::Domain": {"es:AddTags", "es:CreateElasticsearchDomain", "es:DeleteElasticsearchDomain",
		"es:DescribeElasticsearchDomain", "es:ListTags", "es:RemoveTags", "iam:PassRole"},
	"AWS::FSx::FileSystem": {"fsx:CreateFileSystem", "fsx:DeleteFileSystem", "fsx:DescribeFileSystems",
		"fsx:TagResource", "fsx:UntagResource", "fsx:UpdateFileSystem"},
}

// schemaGaps adds actions that a type's handlers call with the execution role but
// its schema leaves out. Unlike handWritten, the row is added to the schema's list,
// not used instead of it. Each row was a denial on a real deploy (CloudTrail
// errorCode AccessDenied or Client.UnauthorizedOperation for the execution role's
// session); actions the service's API reference also requires are included.
var schemaGaps = map[string][]string{
	// CreateMountTarget makes the mount target's network interface with the caller's
	// credentials (denied on a deploy 2026-12-18). The EFS API reference also requires
	// ec2:DescribeSubnets and ec2:DescribeNetworkInterfaces. The interface is deleted
	// by EFS's service-linked role, so delete needs nothing more.
	"AWS::EFS::MountTarget": {"ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets"},
}

// validationReads are what CloudFormation's checks before a deployment read with the
// execution role (calls invokedBy hooks.cloudformation.amazonaws.com). Without them a
// check is skipped silently: a change set that would exceed the VPC quota got no
// warning until servicequotas:GetServiceQuota was granted (measured 2026-12-18). The
// user guide lists the reads under "Validate stack deployments" without saying which
// type needs which, so the two reads every service's quota check may use go on every
// AWS type, and the rest only on the types that were seen to read them.
var validationReads = []string{"cloudwatch:GetMetricData", "servicequotas:GetServiceQuota"}

// validationReadsFor are the type-specific reads, measured with one change set per type
// on 2026-12-18 (an IAM role read the account summary, a function the Lambda account
// settings and its role; buckets, tables, queues, topics, log groups, instances, keys,
// repositories and clusters read nothing more), plus the change set checks the user
// guide lists by type: a bucket or repository being deleted must be empty, and a
// recorder must not clash with the account's.
var validationReadsFor = map[string][]string{
	"AWS::Config::ConfigurationRecorder": {"config:ListConfigurationRecorders"},
	"AWS::EC2::SecurityGroup":            {"ec2:DescribeSecurityGroups"},
	"AWS::ECR::Repository":               {"ecr:ListImages"},
	"AWS::Lambda::Function": {"lambda:GetAccountSettings", "iam:GetRole",
		"iam:ListAttachedRolePolicies", "iam:ListRolePolicies"},
	"AWS::S3::Bucket": {"s3:ListBucket"},
}

// validationReadsIn are the reads every type of a namespace needs: IAM's quotas
// (roles, policies, users, groups, instance profiles) come from the account summary.
var validationReadsIn = map[string][]string{"AWS::IAM": {"iam:GetAccountSummary"}}

// passRole prefixes a token meaning "iam:PassRole, only to this service":
// "iam:PassRole>lambda.amazonaws.com". Documents turns tokens into one statement
// with an iam:PassedToService condition, and AllowedActions reads them back.
const passRole = "iam:PassRole>"

// passedToService maps types whose handlers pass a role to the service principal
// it is passed to, for --pass-role-condition (#7). An empty row means the type
// takes no role, so it needs no iam:PassRole. Types missing here keep a bare
// iam:PassRole, so the flag never breaks a deploy. bench/passrole/ checks each row.
var passedToService = map[string][]string{
	"AWS::ApiGateway::Method":          {"apigateway.amazonaws.com"},
	"AWS::ApiGateway::RestApi":         {},
	"AWS::ECS::Service":                {"ecs.amazonaws.com"},
	"AWS::ECS::TaskDefinition":         {"ecs-tasks.amazonaws.com"},
	"AWS::Events::Rule":                {"events.amazonaws.com"},
	"AWS::Lambda::Function":            {"lambda.amazonaws.com"},
	"AWS::S3::Bucket":                  {"s3.amazonaws.com"},
	"AWS::StepFunctions::StateMachine": {"states.amazonaws.com"},
}

func measured(typ string) bool {
	_, ok := handWritten[typ]
	return ok
}

// EmptyDocument grants nothing. It replaces a split part that is no longer needed,
// since IAM has no empty policy and the part may still be attached.
func EmptyDocument() PolicyDocument {
	return PolicyDocument{Version: "2012-10-17", Statement: []Statement{
		{Sid: "CfnExecPolicyUnused", Effect: "Deny", Action: []string{"none:null"}, Resource: "*"},
	}}
}

// Statement is a policy statement; Resource is "*" or a list of ARNs.
type Statement struct {
	Sid       string                         `json:"Sid"`
	Effect    string                         `json:"Effect"`
	Action    []string                       `json:"Action"`
	Resource  any                            `json:"Resource"`
	Condition map[string]map[string][]string `json:"Condition,omitempty"`
}

// newDoc builds part i; the first part also carries the PassRole statements and,
// with strict, role creation limited to the boundary.
// ponytail: strict writes the role list into part 1 twice and Documents moves only
// plain actions to later parts, so hundreds of role patterns can push part 1 past
// MaxPolicySize (apply then fails with IAM's error); split the roles too if that happens.
func newDoc(i int, actions, services []string, strict *Strict, regions []string) PolicyDocument {
	d := PolicyDocument{Version: "2012-10-17"}
	defer func() { // --region-condition: every Allow only in the regions the stacks use
		if len(regions) == 0 {
			return
		}
		for j := range d.Statement {
			st := &d.Statement[j]
			if st.Condition == nil {
				st.Condition = map[string]map[string][]string{}
			}
			if st.Condition["StringEquals"] == nil {
				st.Condition["StringEquals"] = map[string][]string{}
			}
			st.Condition["StringEquals"][requestedRegion] = regions
		}
	}()
	var create []string
	var roles any = "*"
	pass := false // strict: a scoped, unconditioned iam:PassRole
	if strict != nil {
		roles = strict.Roles
		var rest []string
		for _, a := range actions {
			switch a {
			case "iam:CreateRole", "iam:PutRolePermissionsBoundary":
				create = append(create, a)
			case "iam:PassRole":
				pass = true
			default:
				rest = append(rest, a)
			}
		}
		actions = rest
		if len(strict.Roles) == 0 { // no role to pass, so no iam:PassRole at all
			pass, services = false, nil
		}
	}
	actions, scoped := scopedActions(actions)
	if len(actions) > 0 {
		d.Statement = append(d.Statement, Statement{
			Sid: fmt.Sprintf("CfnExecPolicy%d", i), Effect: "Allow", Action: actions, Resource: "*",
		})
	}
	for _, svc := range sortedKeys(scoped) { // --scope-resources
		d.Statement = append(d.Statement, Statement{
			Sid: fmt.Sprintf("CfnExecPolicyScoped%s%d", strings.ToUpper(svc[:1])+svc[1:], i), Effect: "Allow", Action: scoped[svc], Resource: resourceScopes[svc],
		})
	}
	if len(create) > 0 {
		d.Statement = append(d.Statement, Statement{
			Sid: fmt.Sprintf("CfnExecPolicyCreateRole%d", i), Effect: "Allow", Action: create, Resource: "*",
			Condition: map[string]map[string][]string{"StringLike": {"iam:PermissionsBoundary": {"arn:*:iam::*:policy/" + strict.Boundary}}},
		})
	}
	if pass {
		d.Statement = append(d.Statement, Statement{
			Sid: fmt.Sprintf("CfnExecPolicyPassRoleScoped%d", i), Effect: "Allow", Action: []string{"iam:PassRole"}, Resource: roles,
		})
	}
	if i == 1 && len(services) > 0 {
		d.Statement = append(d.Statement, Statement{
			Sid: "CfnExecPolicyPassRole", Effect: "Allow", Action: []string{"iam:PassRole"}, Resource: roles,
			Condition: map[string]map[string][]string{"StringEquals": {"iam:PassedToService": services}},
		})
	}
	return d
}

func size(d PolicyDocument) int {
	b, _ := json.Marshal(d)
	return len(b)
}

// Documents splits actions into as few policy documents as fit the size limit,
// always at least one. strict is nil unless --strict.
func Documents(actions []string, strict *Strict) []PolicyDocument {
	return DocumentsIn(actions, strict, nil)
}

// DocumentsIn is Documents with every statement limited to regions (--region-condition);
// nil regions add no condition.
func DocumentsIn(actions []string, strict *Strict, regions []string) []PolicyDocument {
	sort.Strings(actions)
	var plain, services []string
	for _, a := range actions {
		if svc, ok := strings.CutPrefix(a, passRole); ok {
			services = append(services, svc)
		} else {
			plain = append(plain, a)
		}
	}
	var docs []PolicyDocument
	var cur []string
	for _, a := range plain {
		if len(cur) > 0 && size(newDoc(len(docs)+1, append(append([]string{}, cur...), a), services, strict, regions)) > MaxPolicySize {
			docs = append(docs, newDoc(len(docs)+1, cur, services, strict, regions))
			cur = nil
		}
		cur = append(cur, a)
	}
	if len(cur) > 0 || len(docs) == 0 && len(services) > 0 {
		docs = append(docs, newDoc(len(docs)+1, cur, services, strict, regions))
	}
	if len(docs) == 0 { // nothing needed; IAM has no empty policy
		docs = append(docs, EmptyDocument())
	}
	return docs
}

// statements returns the statements of a policy document (a list or a single one).
func statements(doc []byte) ([]map[string]any, error) {
	var d struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	var stmts []map[string]any
	if err := json.Unmarshal(d.Statement, &stmts); err != nil {
		var one map[string]any
		if err := json.Unmarshal(d.Statement, &one); err != nil {
			return nil, err
		}
		stmts = []map[string]any{one}
	}
	return stmts, nil
}

// stringList returns a string or list-of-strings policy element as a list.
func stringList(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if str, ok := x.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

// AllowedActions extracts Allow actions from a policy document.
func AllowedActions(doc []byte) ([]string, error) {
	stmts, err := statements(doc)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range stmts {
		if s["Effect"] != "Allow" {
			continue
		}
		as := stringList(s["Action"])
		if services := passedTo(s); services != nil && len(as) == 1 && as[0] == "iam:PassRole" {
			for _, svc := range services {
				out = append(out, passRole+svc)
			}
			continue
		}
		out = append(out, as...)
	}
	return out, nil
}

// passedTo returns the services of the condition Documents writes, or nil. The
// region condition of --region-condition may sit beside it.
func passedTo(s map[string]any) []string {
	cond, _ := s["Condition"].(map[string]any)
	eq, _ := cond["StringEquals"].(map[string]any)
	n := len(eq)
	if _, ok := eq[requestedRegion]; ok {
		n--
	}
	if len(cond) != 1 || n != 1 {
		return nil
	}
	return stringList(eq["iam:PassedToService"])
}

const requestedRegion = "aws:RequestedRegion"

// DocRegions returns the regions the Allow statements of a policy document are
// limited to by --region-condition, or nil when one of them is not limited.
func DocRegions(doc []byte) ([]string, error) {
	stmts, err := statements(doc)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range stmts {
		if s["Effect"] != "Allow" {
			continue
		}
		cond, _ := s["Condition"].(map[string]any)
		eq, _ := cond["StringEquals"].(map[string]any)
		regs := stringList(eq[requestedRegion])
		if len(regs) == 0 {
			return nil, nil
		}
		out = mergeRoles(out, regs)
	}
	return out, nil
}

// RequestedRegions returns the regions the stacks deploy to, plus us-east-1, where
// the global services (IAM, CloudFront, Route 53, Organizations) take requests.
// Nested stacks and deployed templates are in a region of their parents; a stack
// with no region (env-agnostic, or a template file) is in fallback.
func RequestedRegions(tpls []*Template, fallback string) ([]string, error) {
	out := []string{"us-east-1"}
	for _, t := range tpls {
		if strings.HasSuffix(t.Path, ".nested.template.json") || strings.HasPrefix(t.Path, "deployed:") {
			continue
		}
		r := t.Region
		if r == "" {
			r = fallback
		}
		if r == "" {
			return nil, fmt.Errorf("--region-condition: %s has no region; set AWS_REGION", t.Path)
		}
		out = mergeRoles(out, []string{r})
	}
	return out, nil
}

// PassRoleResources returns the role ARN patterns the iam:PassRole statements --strict
// writes are scoped to, so apply can keep the ones other apps need.
func PassRoleResources(doc []byte) ([]string, error) {
	stmts, err := statements(doc)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range stmts {
		as := stringList(s["Action"])
		if s["Effect"] != "Allow" || len(as) != 1 || as[0] != "iam:PassRole" {
			continue
		}
		for _, r := range stringList(s["Resource"]) {
			if r != "*" && !contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out, nil
}
