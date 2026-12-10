"""Terraform (HCL) and CloudFormation checks. Both emit the same cloud rule ids."""
from __future__ import annotations

import json
import re

from .. import hclparse
from ..catalog import make_finding
from ..yamlparse import line_of, load_all

OPEN_CIDRS = {"0.0.0.0/0", "::/0", "*", "internet", "any", "0.0.0.0"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 23: "Telnet", 5985: "WinRM", 5986: "WinRM"}
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 27017: "MongoDB",
            6379: "Redis", 9200: "Elasticsearch", 5601: "Kibana", 11211: "Memcached", 2375: "Docker API",
            2379: "etcd", 10250: "Kubelet"}
SENSITIVE_PORTS = {**ADMIN_PORTS, **DB_PORTS}


def _ports_hit(from_port, to_port):
    try:
        lo, hi = int(from_port), int(to_port)
    except (TypeError, ValueError):
        return []
    if lo <= 0 and hi in (0, 65535, -1) or (lo == 0 and hi == 0):
        return ["all"]
    if hi - lo >= 1000:
        return ["all"]
    return [f"{p}/{n}" for p, n in SENSITIVE_PORTS.items() if lo <= p <= hi]


def _port_spec_hit(spec) -> list:
    """Azure/GCP style port specs: '22', '20-30', '*', ['22','3389']."""
    specs = spec if isinstance(spec, list) else [spec]
    hits = []
    for s in specs:
        s = str(s).strip().strip('"')
        if s in ("*", "", "None", "0-65535"):
            return ["all"]
        if "-" in s:
            a, b = s.split("-", 1)
            hits += _ports_hit(a, b)
        elif s.isdigit():
            hits += _ports_hit(s, s)
    return hits


def _is_open(cidrs) -> bool:
    if cidrs is None:
        return False
    if not isinstance(cidrs, list):
        cidrs = [cidrs]
    return any(str(c).strip().lower() in OPEN_CIDRS for c in cidrs)


def _policy_wildcards(text: str) -> tuple:
    """Return (wildcard_action, wildcard_resource) for a policy document in JSON/HCL/raw form."""
    t = text if isinstance(text, str) else json.dumps(text)
    act = re.search(r"""(?i)["']?actions?["']?\s*[:=]\s*\[?\s*["'](\*|[a-z0-9\-]+:\*)["']""", t)
    res = re.search(r"""(?i)["']?resources?["']?\s*[:=]\s*\[?\s*["']\*["']""", t)
    allow = not re.search(r"""(?i)["']?effect["']?\s*[:=]\s*["']deny["']""", t) or re.search(r"""(?i)effect["']?\s*[:=]\s*["']allow""", t)
    return (act.group(1) if act and allow else None), bool(res)


# ===================================================================== Terraform
SECRET_ATTRS = ("access_key", "secret_key", "token", "client_secret", "password", "credentials")


def _lit_str(v) -> bool:
    return isinstance(v, str) and not re.match(r"^(var|local|data|module|each|count|path|terraform)\.", v) and "${" not in v and "(" not in v


class TF:
    def __init__(self, rel):
        self.rel = rel
        self.out = []

    def add(self, rule, line, msg, snippet="", **kw):
        self.out.append(make_finding(rule, self.rel, line, msg, snippet, **kw))

    def run(self, root: hclparse.Block):
        for blk in root.blocks:
            if blk.type == "provider":
                self.provider(blk)
            elif blk.type in ("resource", "data") and len(blk.labels) >= 2:
                rtype, name = blk.labels[0], blk.labels[1]
                fn = getattr(self, "r_" + rtype, None)
                addr = f"{rtype}.{name}"
                if fn:
                    fn(blk, addr)
                if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
                             "aws_iam_policy_document", "aws_s3_bucket_policy"):
                    self.iam(blk, addr)

    def provider(self, blk):
        for attr in SECRET_ATTRS:
            v = blk.get(attr)
            if _lit_str(v) and len(v) >= 8:
                self.add("CLOUD-HARDCODED-CREDENTIALS", blk.line_of(attr), f"provider \"{blk.labels[0] if blk.labels else '?'}\" has a literal `{attr}`", f"{attr} = \"****\"")

    # ---- AWS
    def r_aws_s3_bucket(self, b, addr):
        if b.get("acl") in ("public-read", "public-read-write", "authenticated-read"):
            self.add("AWS-S3-PUBLIC-ACL", b.line_of("acl"), f"{addr} uses ACL `{b.get('acl')}`", f"acl = \"{b.get('acl')}\"")

    def r_aws_s3_bucket_acl(self, b, addr):
        self.r_aws_s3_bucket(b, addr)

    def r_aws_s3_bucket_public_access_block(self, b, addr):
        for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            if b.get(k) is False:
                self.add("AWS-S3-PUBLIC-ACCESS-BLOCK", b.line_of(k), f"{addr} sets {k} = false", f"{k} = false")

    def r_aws_security_group(self, b, addr):
        for ing in b.children("ingress"):
            self._sg_rule(addr, ing, ing.get("cidr_blocks") or ing.get("ipv6_cidr_blocks"), ing.get("from_port"), ing.get("to_port"), ing.get("protocol"), ing.line)
        ingress_attr = b.get("ingress")
        if isinstance(ingress_attr, list):
            for ing in ingress_attr:
                if isinstance(ing, dict):
                    self._sg_rule(addr, None, ing.get("cidr_blocks"), ing.get("from_port"), ing.get("to_port"), ing.get("protocol"), b.line_of("ingress"))

    def r_aws_security_group_rule(self, b, addr):
        if b.get("type") == "ingress":
            self._sg_rule(addr, b, b.get("cidr_blocks") or b.get("ipv6_cidr_blocks"), b.get("from_port"), b.get("to_port"), b.get("protocol"), b.line)

    def r_aws_vpc_security_group_ingress_rule(self, b, addr):
        self._sg_rule(addr, b, b.get("cidr_ipv4") or b.get("cidr_ipv6"), b.get("from_port", 0), b.get("to_port", 65535), b.get("ip_protocol"), b.line)

    def _sg_rule(self, addr, blk, cidrs, fp, tp, proto, line):
        if not _is_open(cidrs):
            return
        if str(proto) in ("-1", "all"):
            hits = ["all"]
        else:
            hits = _ports_hit(fp, tp)
        if "all" in hits:
            self.add("CLOUD-NET-ALL-TRAFFIC-OPEN", line, f"{addr} allows all traffic from the internet", f"cidr={cidrs} ports={fp}-{tp} proto={proto}")
        elif hits:
            self.add("CLOUD-NET-ADMIN-PORT-OPEN", line, f"{addr} exposes {', '.join(hits)} to the internet", f"cidr={cidrs} ports={fp}-{tp}")

    def r_aws_db_instance(self, b, addr):
        if b.get("publicly_accessible") is True:
            self.add("CLOUD-DB-PUBLIC", b.line_of("publicly_accessible"), f"{addr} is publicly accessible", "publicly_accessible = true")
        if b.get("storage_encrypted") is not True and not b.get("replicate_source_db"):
            self.add("CLOUD-STORAGE-UNENCRYPTED", b.line_of("storage_encrypted"), f"{addr} does not enable storage_encrypted", f"storage_encrypted = {b.raw('storage_encrypted') or '(unset)'}")

    def r_aws_rds_cluster(self, b, addr):
        if b.get("storage_encrypted") is not True:
            self.add("CLOUD-STORAGE-UNENCRYPTED", b.line_of("storage_encrypted"), f"{addr} does not enable storage_encrypted", f"storage_encrypted = {b.raw('storage_encrypted') or '(unset)'}")

    def r_aws_ebs_volume(self, b, addr):
        if b.get("encrypted") is not True:
            self.add("CLOUD-STORAGE-UNENCRYPTED", b.line_of("encrypted"), f"{addr} is not encrypted", f"encrypted = {b.raw('encrypted') or '(unset)'}")

    def r_aws_instance(self, b, addr):
        mo = b.child("metadata_options")
        if mo is None or mo.get("http_tokens") != "required":
            self.add("AWS-IMDSV1-ENABLED", mo.line_of("http_tokens") if mo else b.line, f"{addr} does not require IMDSv2", "metadata_options.http_tokens != \"required\"")
        for rbd in b.children("root_block_device") + b.children("ebs_block_device"):
            if rbd.get("encrypted") is False:
                self.add("CLOUD-STORAGE-UNENCRYPTED", rbd.line_of("encrypted"), f"{addr} has an unencrypted block device", "encrypted = false")

    def r_aws_launch_template(self, b, addr):
        mo = b.child("metadata_options")
        if mo is None or mo.get("http_tokens") != "required":
            self.add("AWS-IMDSV1-ENABLED", mo.line_of("http_tokens") if mo else b.line, f"{addr} does not require IMDSv2", "metadata_options.http_tokens != \"required\"")

    def r_aws_cloudtrail(self, b, addr):
        if b.get("enable_logging") is False:
            self.add("AWS-CLOUDTRAIL-WEAK", b.line_of("enable_logging"), f"{addr} has logging disabled", "enable_logging = false", severity="high")
        if b.get("is_multi_region_trail") is not True:
            self.add("AWS-CLOUDTRAIL-WEAK", b.line_of("is_multi_region_trail"), f"{addr} is not multi-region", "is_multi_region_trail != true")
        if b.get("enable_log_file_validation") is not True:
            self.add("AWS-CLOUDTRAIL-WEAK", b.line_of("enable_log_file_validation"), f"{addr} lacks log file validation", "enable_log_file_validation != true", severity="low")

    def r_aws_kms_key(self, b, addr):
        if b.get("enable_key_rotation") is not True and b.get("customer_master_key_spec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT":
            self.add("CLOUD-KMS-NO-ROTATION", b.line_of("enable_key_rotation"), f"{addr} has key rotation disabled", "enable_key_rotation != true")

    def r_aws_eks_cluster(self, b, addr):
        vc = b.child("vpc_config")
        if vc is not None and vc.get("endpoint_public_access") is not False:
            cidrs = vc.get("public_access_cidrs")
            if cidrs is None or _is_open(cidrs):
                self.add("CLOUD-K8S-PUBLIC-ENDPOINT", vc.line_of("endpoint_public_access"), f"{addr} API endpoint is public to 0.0.0.0/0", "endpoint_public_access = true")

    def r_aws_iam_user_policy_attachment(self, b, addr):
        if "AdministratorAccess" in str(b.get("policy_arn")):
            self.add("CLOUD-IAM-ADMIN-ROLE", b.line_of("policy_arn"), f"{addr} attaches AdministratorAccess", "policy_arn = AdministratorAccess")

    r_aws_iam_role_policy_attachment = r_aws_iam_user_policy_attachment
    r_aws_iam_group_policy_attachment = r_aws_iam_user_policy_attachment

    def iam(self, b, addr):
        if b.labels[0] == "aws_iam_policy_document":
            for st in b.children("statement"):
                if st.get("effect", "Allow") != "Allow":
                    continue
                acts = st.get("actions") or []
                if isinstance(acts, list) and any(a == "*" or str(a).endswith(":*") for a in acts):
                    a = next(a for a in acts if a == "*" or str(a).endswith(":*"))
                    self.add("CLOUD-IAM-WILDCARD", st.line_of("actions"), f"{addr} allows `{a}`", f"actions = {acts}",
                             severity="critical" if a == "*" and "*" in (st.get("resources") or []) else None)
                for p in st.children("principals"):
                    if p.get("identifiers") == ["*"] and b.labels[0]:
                        self.add("AWS-S3-PUBLIC-POLICY", p.line, f"{addr} grants access to any principal", "identifiers = [\"*\"]")
            return
        attr = "policy"
        raw = b.raw(attr) or str(b.get(attr) or "")
        if not raw:
            return
        if b.labels[0] == "aws_s3_bucket_policy":
            if re.search(r"""(?i)principal["']?\s*[:=]\s*(["']\*["']|\{\s*["']?AWS["']?\s*[:=]\s*["']\*["'])""", raw) and not re.search(r"(?i)condition", raw):
                self.add("AWS-S3-PUBLIC-POLICY", b.line_of(attr), f"{addr} allows Principal \"*\" without conditions", "Principal: \"*\"")
            return
        act, res = _policy_wildcards(raw)
        if act:
            self.add("CLOUD-IAM-WILDCARD", b.line_of(attr), f"{addr} allows `{act}`" + (" on `*`" if res else ""), f"Action: {act}",
                     severity="critical" if act == "*" and res else None)

    # ---- Azure
    def r_azurerm_storage_account(self, b, addr):
        for k in ("enable_https_traffic_only", "https_traffic_only_enabled"):
            if b.get(k) is False:
                self.add("AZURE-STORAGE-INSECURE", b.line_of(k), f"{addr} allows plain HTTP", f"{k} = false")
        if b.get("min_tls_version") in ("TLS1_0", "TLS1_1"):
            self.add("AZURE-STORAGE-INSECURE", b.line_of("min_tls_version"), f"{addr} allows {b.get('min_tls_version')}", f"min_tls_version = {b.get('min_tls_version')}", severity="medium")
        for k in ("allow_blob_public_access", "allow_nested_items_to_be_public"):
            if b.get(k) is True:
                self.add("AZURE-STORAGE-INSECURE", b.line_of(k), f"{addr} allows public blob access", f"{k} = true")

    def _nsg_rule(self, addr, r, line):
        if str(r.get("direction", "")).lower() != "inbound" or str(r.get("access", "")).lower() != "allow":
            return
        src = r.get("source_address_prefix") or r.get("source_address_prefixes")
        if not _is_open(src):
            return
        hits = _port_spec_hit(r.get("destination_port_range") or r.get("destination_port_ranges") or "*")
        if "all" in hits:
            self.add("CLOUD-NET-ALL-TRAFFIC-OPEN", line, f"{addr} allows all inbound traffic from the internet", f"source={src}")
        elif hits:
            self.add("CLOUD-NET-ADMIN-PORT-OPEN", line, f"{addr} exposes {', '.join(hits)} to the internet", f"source={src}")

    def r_azurerm_network_security_rule(self, b, addr):
        self._nsg_rule(addr, {k: b.get(k) for k in b.attrs}, b.line)

    def r_azurerm_network_security_group(self, b, addr):
        for r in b.children("security_rule"):
            self._nsg_rule(addr, {k: r.get(k) for k in r.attrs}, r.line)

    def r_azurerm_mssql_firewall_rule(self, b, addr):
        if b.get("start_ip_address") == "0.0.0.0" and b.get("end_ip_address") == "255.255.255.255":
            self.add("CLOUD-DB-PUBLIC", b.line, f"{addr} allows the entire internet", "0.0.0.0 - 255.255.255.255")

    r_azurerm_sql_firewall_rule = r_azurerm_mssql_firewall_rule
    r_azurerm_postgresql_firewall_rule = r_azurerm_mssql_firewall_rule
    r_azurerm_mysql_firewall_rule = r_azurerm_mssql_firewall_rule

    def r_azurerm_kubernetes_cluster(self, b, addr):
        if b.get("role_based_access_control_enabled") is False:
            self.add("CLOUD-K8S-PUBLIC-ENDPOINT", b.line_of("role_based_access_control_enabled"), f"{addr} disables Kubernetes RBAC", "role_based_access_control_enabled = false", severity="high")

    # ---- GCP
    def r_google_compute_firewall(self, b, addr):
        if str(b.get("direction", "INGRESS")).upper() != "INGRESS" or not _is_open(b.get("source_ranges")):
            return
        for al in b.children("allow"):
            ports = al.get("ports")
            hits = ["all"] if not ports or str(al.get("protocol")) == "all" else _port_spec_hit(ports)
            if "all" in hits:
                self.add("CLOUD-NET-ALL-TRAFFIC-OPEN", al.line, f"{addr} allows all {al.get('protocol')} traffic from 0.0.0.0/0", f"protocol={al.get('protocol')}")
            elif hits:
                self.add("CLOUD-NET-ADMIN-PORT-OPEN", al.line, f"{addr} exposes {', '.join(hits)} to 0.0.0.0/0", f"ports={ports}")

    def r_google_storage_bucket_iam_member(self, b, addr):
        members = b.get("members") or [b.get("member")]
        if any(m in ("allUsers", "allAuthenticatedUsers") for m in members if isinstance(m, str)):
            self.add("GCP-BUCKET-PUBLIC", b.line, f"{addr} grants {members} access", f"members = {members}")

    r_google_storage_bucket_iam_binding = r_google_storage_bucket_iam_member

    def r_google_storage_bucket(self, b, addr):
        if b.get("uniform_bucket_level_access") is False:
            self.add("GCP-BUCKET-PUBLIC", b.line_of("uniform_bucket_level_access"), f"{addr} disables uniform bucket-level access", "uniform_bucket_level_access = false", severity="low")

    def r_google_sql_database_instance(self, b, addr):
        for s in b.children("settings"):
            for ipc in s.children("ip_configuration"):
                for an in ipc.children("authorized_networks"):
                    if _is_open(an.get("value")):
                        self.add("CLOUD-DB-PUBLIC", an.line, f"{addr} authorizes 0.0.0.0/0", "authorized_networks.value = 0.0.0.0/0")

    def r_google_container_cluster(self, b, addr):
        if b.get("enable_legacy_abac") is True:
            self.add("CLOUD-K8S-PUBLIC-ENDPOINT", b.line_of("enable_legacy_abac"), f"{addr} enables legacy ABAC", "enable_legacy_abac = true", severity="high")

    def r_google_compute_instance(self, b, addr):
        for sa in b.children("service_account"):
            scopes = sa.get("scopes") or []
            if isinstance(scopes, list) and "cloud-platform" in scopes:
                self.add("GCP-COMPUTE-INSECURE", sa.line_of("scopes"), f"{addr} uses the full cloud-platform scope", "scopes = [\"cloud-platform\"]")
        md = b.get("metadata")
        if isinstance(md, dict) and str(md.get("serial-port-enable", "")).lower() in ("true", "1"):
            self.add("GCP-COMPUTE-INSECURE", b.line_of("metadata"), f"{addr} enables the serial port", "serial-port-enable = true")

    def r_google_project_iam_member(self, b, addr):
        if b.get("role") in ("roles/owner", "roles/editor"):
            self.add("CLOUD-IAM-ADMIN-ROLE", b.line_of("role"), f"{addr} grants {b.get('role')}", f"role = {b.get('role')}")

    r_google_project_iam_binding = r_google_project_iam_member


def scan_terraform(ctx) -> list:
    out = []
    for rel in ctx.files:
        if rel.endswith(".tf"):
            text = ctx.read(rel)
            if not text:
                continue
            try:
                root = hclparse.parse(text)
            except Exception as exc:
                ctx.notes.append(f"could not parse {rel}: {exc!r}")
                continue
            t = TF(rel)
            t.run(root)
            out.extend(t.out)
    return out


# ===================================================================== CloudFormation
def _cfn_true(v) -> bool:
    return v is True or str(v).lower() == "true"


class CFN:
    def __init__(self, rel):
        self.rel = rel
        self.out = []

    def add(self, rule, line, msg, snippet="", **kw):
        self.out.append(make_finding(rule, self.rel, line, msg, snippet, **kw))

    def run(self, doc):
        for pname, p in (doc.get("Parameters") or {}).items():
            if isinstance(p, dict) and re.search(r"(?i)password|secret|token|apikey|api_key", pname):
                if p.get("Default") not in (None, "") and not _cfn_true(p.get("NoEcho")):
                    self.add("CFN-SECRET-PARAMETER", line_of(p, "Default", line_of(doc.get("Parameters"), pname)), f"Parameter `{pname}` has a default and no NoEcho", f"{pname}.Default = ****")
        res = doc.get("Resources") or {}
        for name, r in res.items():
            if not isinstance(r, dict):
                continue
            t = str(r.get("Type", ""))
            props = r.get("Properties") or {}
            if not isinstance(props, dict):
                props = {}
            ln = line_of(res, name)
            addr = f"{t} {name}"
            pl = lambda k: line_of(props, k, ln)  # noqa: E731
            if t == "AWS::S3::Bucket":
                if props.get("AccessControl") in ("PublicRead", "PublicReadWrite", "AuthenticatedRead"):
                    self.add("AWS-S3-PUBLIC-ACL", pl("AccessControl"), f"{addr} uses {props.get('AccessControl')}", f"AccessControl: {props.get('AccessControl')}")
                pab = props.get("PublicAccessBlockConfiguration")
                if isinstance(pab, dict):
                    for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"):
                        if pab.get(k) is False or str(pab.get(k)).lower() == "false":
                            self.add("AWS-S3-PUBLIC-ACCESS-BLOCK", line_of(pab, k, ln), f"{addr} sets {k}: false", f"{k}: false")
                if "BucketEncryption" not in props:
                    self.add("AWS-S3-NO-ENCRYPTION", ln, f"{addr} has no BucketEncryption", "BucketEncryption: (unset)")
            elif t == "AWS::S3::BucketPolicy":
                doc_s = json.dumps(props.get("PolicyDocument") or {})
                if re.search(r'"Principal":\s*("\*"|\{"AWS":\s*"\*"\})', doc_s) and "Condition" not in doc_s:
                    self.add("AWS-S3-PUBLIC-POLICY", pl("PolicyDocument"), f"{addr} allows Principal \"*\"", "Principal: \"*\"")
            elif t in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress"):
                rules = props.get("SecurityGroupIngress") if t == "AWS::EC2::SecurityGroup" else [props]
                for i, ing in enumerate(rules or []):
                    if not isinstance(ing, dict):
                        continue
                    cidr = ing.get("CidrIp") or ing.get("CidrIpv6")
                    if not _is_open(cidr):
                        continue
                    iln = line_of(rules, i, ln) if t == "AWS::EC2::SecurityGroup" else ln
                    proto = str(ing.get("IpProtocol", ""))
                    hits = ["all"] if proto in ("-1", "all") else _ports_hit(ing.get("FromPort"), ing.get("ToPort"))
                    if "all" in hits:
                        self.add("CLOUD-NET-ALL-TRAFFIC-OPEN", iln, f"{addr} allows all traffic from {cidr}", f"CidrIp: {cidr} IpProtocol: {proto}")
                    elif hits:
                        self.add("CLOUD-NET-ADMIN-PORT-OPEN", iln, f"{addr} exposes {', '.join(hits)} to {cidr}", f"CidrIp: {cidr} Ports: {ing.get('FromPort')}-{ing.get('ToPort')}")
            elif t in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
                if _cfn_true(props.get("PubliclyAccessible")):
                    self.add("CLOUD-DB-PUBLIC", pl("PubliclyAccessible"), f"{addr} is publicly accessible", "PubliclyAccessible: true")
                if not _cfn_true(props.get("StorageEncrypted")) and not props.get("SourceDBInstanceIdentifier"):
                    self.add("CLOUD-STORAGE-UNENCRYPTED", pl("StorageEncrypted"), f"{addr} does not enable StorageEncrypted", f"StorageEncrypted: {props.get('StorageEncrypted', '(unset)')}")
            elif t == "AWS::EC2::Volume":
                if not _cfn_true(props.get("Encrypted")):
                    self.add("CLOUD-STORAGE-UNENCRYPTED", pl("Encrypted"), f"{addr} is not encrypted", f"Encrypted: {props.get('Encrypted', '(unset)')}")
            elif t in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
                docs = [props.get("PolicyDocument")] + [p.get("PolicyDocument") for p in props.get("Policies") or [] if isinstance(p, dict)]
                for d in docs:
                    if not isinstance(d, dict):
                        continue
                    for st in d.get("Statement") or []:
                        if not isinstance(st, dict) or st.get("Effect") != "Allow":
                            continue
                        acts = st.get("Action")
                        acts = acts if isinstance(acts, list) else [acts]
                        resources = st.get("Resource")
                        resources = resources if isinstance(resources, list) else [resources]
                        wild = [a for a in acts if a == "*" or str(a).endswith(":*")]
                        if wild:
                            self.add("CLOUD-IAM-WILDCARD", line_of(st, "Action", ln), f"{addr} allows `{wild[0]}`", f"Action: {wild[0]}",
                                     severity="critical" if "*" in wild and "*" in resources else None)
                for arn in props.get("ManagedPolicyArns") or []:
                    if "AdministratorAccess" in str(arn):
                        self.add("CLOUD-IAM-ADMIN-ROLE", pl("ManagedPolicyArns"), f"{addr} attaches AdministratorAccess", "AdministratorAccess")
            elif t == "AWS::CloudTrail::Trail":
                if not _cfn_true(props.get("IsMultiRegionTrail")):
                    self.add("AWS-CLOUDTRAIL-WEAK", pl("IsMultiRegionTrail"), f"{addr} is not multi-region", "IsMultiRegionTrail != true")
                if not _cfn_true(props.get("EnableLogFileValidation")):
                    self.add("AWS-CLOUDTRAIL-WEAK", pl("EnableLogFileValidation"), f"{addr} lacks log file validation", "EnableLogFileValidation != true", severity="low")
            elif t == "AWS::KMS::Key":
                if not _cfn_true(props.get("EnableKeyRotation")) and props.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT":
                    self.add("CLOUD-KMS-NO-ROTATION", pl("EnableKeyRotation"), f"{addr} has key rotation disabled", "EnableKeyRotation != true")
            elif t in ("AWS::EC2::Instance", "AWS::EC2::LaunchTemplate"):
                data = props.get("LaunchTemplateData", props) if t == "AWS::EC2::LaunchTemplate" else props
                mo = data.get("MetadataOptions") if isinstance(data, dict) else None
                if not isinstance(mo, dict) or mo.get("HttpTokens") != "required":
                    self.add("AWS-IMDSV1-ENABLED", ln, f"{addr} does not require IMDSv2", "MetadataOptions.HttpTokens != required")
            elif t == "AWS::EKS::Cluster":
                rvc = props.get("ResourcesVpcConfig") or {}
                if isinstance(rvc, dict) and rvc.get("EndpointPublicAccess") is not False and not rvc.get("PublicAccessCidrs"):
                    self.add("CLOUD-K8S-PUBLIC-ENDPOINT", pl("ResourcesVpcConfig"), f"{addr} API endpoint is public", "EndpointPublicAccess: true")


def _is_cfn(doc) -> bool:
    if not isinstance(doc, dict):
        return False
    if "AWSTemplateFormatVersion" in doc:
        return True
    res = doc.get("Resources")
    return isinstance(res, dict) and any(isinstance(r, dict) and str(r.get("Type", "")).startswith(("AWS::", "Custom::")) for r in res.values())


def scan_cloudformation(ctx) -> list:
    out = []
    for rel in ctx.files:
        low = rel.lower()
        if not low.endswith((".yaml", ".yml", ".json", ".template")):
            continue
        text = ctx.read(rel)
        if not text or ("AWSTemplateFormatVersion" not in text and "AWS::" not in text):
            continue
        if low.endswith(".json"):
            try:
                docs = [json.loads(text)]
            except Exception:
                continue
            docs = [_json_lines(d, text) for d in docs]
        else:
            docs = load_all(text)
        for d in docs:
            if _is_cfn(d):
                c = CFN(rel)
                c.run(d)
                out.extend(c.out)
    return out


def _json_lines(doc, text):
    """Re-parse JSON CloudFormation through the YAML loader to get line numbers (JSON is YAML)."""
    docs = load_all(text)
    return docs[0] if docs and isinstance(docs[0], dict) else doc
